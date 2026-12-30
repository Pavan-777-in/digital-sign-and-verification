"""Prepare the first SignSecure cloud installation without a local database connection.

Only for the pre-provisioned, empty SignSecure project. The resulting SQL is
run by the project owner in the authenticated Supabase SQL editor. No database
owner password, plaintext runtime password, admin password or master key is
included in the SQL. Keep both generated files private.
"""
import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
import uuid
import warnings
from urllib.parse import quote

from src.config import PROJECT_ROOT, KEYS_DIR
from src.core.pdf_certificate import validate_display_name
from src.database.audit_manager import GENESIS
from src.security.crypto import account_mac, hash_password, integrity_mac
from src.security.service import email_normalized, username_normalized, now

PROJECT_REF = "pkfbjsshsgkuncoicevv"
POOLER_HOST = "aws-1-ap-south-1.pooler.supabase.com"
PRIVATE_TABLES = (
    "accounts", "sessions", "signers", "signed_documents", "audit_history",
    "account_keys", "account_documents", "security_events", "throttles",
    "security_policy", "master_key_check",
)


def scram_verifier(password, *, salt=None):
    """RFC 5802 / PostgreSQL verifier for an ASCII randomly generated password."""
    salt = secrets.token_bytes(16) if salt is None else salt
    iterations = 4096
    salted = hashlib.pbkdf2_hmac("sha256", password.encode("ascii"), salt, iterations)
    client = hmac.digest(salted, b"Client Key", "sha256")
    stored = hashlib.sha256(client).digest()
    server = hmac.digest(salted, b"Server Key", "sha256")
    b64 = lambda data: base64.b64encode(data).decode("ascii")
    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored)}:{b64(server)}"


def literal(value):
    if isinstance(value, int):
        return str(value)
    if not isinstance(value, str) or "\x00" in value:
        raise ValueError("Invalid SQL value.")
    # The generated transaction explicitly enables standard_conforming_strings.
    return "'" + value.replace("'", "''") + "'"


def make_bundle(username, display_name, email, password, *, runtime_password, master):
    """Return a TOML/dotenv configuration and a guarded activation transaction."""
    if len(master) != 64 or len(bytes.fromhex(master)) != 32:
        raise ValueError("Invalid master key.")
    if not runtime_password.isascii() or len(runtime_password) < 32:
        raise ValueError("Invalid runtime password.")
    row = {
        "id": uuid.uuid4().hex,
        "username": username_normalized(username),
        "display_name": validate_display_name(display_name),
        "email": email_normalized(email),
        "password_hash": hash_password(password),
        "role": "super_admin",
        "status": "approved",
        "must_change": 0,
        "created_at": now(),
    }
    # Use precisely the same MAC formats as the normal terminal bootstrap.
    previous = os.environ.get("SDS_MASTER_KEY")
    try:
        os.environ["SDS_MASTER_KEY"] = master
        key_check = integrity_mac(KEYS_DIR, "master-key-check", b"SignSecure registry v8")
        row["account_mac"] = account_mac(KEYS_DIR, row)
        event_payload = json.dumps(
            [GENESIS, row["id"], "ADMIN_BOOTSTRAP", "SUCCESS", row["created_at"]],
            ensure_ascii=False, separators=(",", ":"),
        ).encode("utf-8")
        event_mac = integrity_mac(KEYS_DIR, "audit", event_payload)
    finally:
        if previous is None:
            os.environ.pop("SDS_MASTER_KEY", None)
        else:
            os.environ["SDS_MASTER_KEY"] = previous

    env = (
        f"SDS_DATABASE_URL='postgresql://signsecure_app.{PROJECT_REF}:"
        f"{quote(runtime_password, safe='')}@{POOLER_HOST}:5432/postgres?sslmode=verify-full'\n"
        f"SDS_MASTER_KEY='{master}'\n"
    )
    # Abort the whole transaction for a nonempty registry or unexpected role.
    checks = "\n".join(
        f"  IF EXISTS (SELECT 1 FROM signsecure_private.{table}) THEN "
        "RAISE EXCEPTION 'Registry is not empty; activation refused'; END IF;"
        for table in PRIVATE_TABLES
    )
    account_fields = (
        "id", "username", "display_name", "email", "password_hash", "role",
        "status", "must_change", "created_at", "account_mac",
    )
    account_values = ", ".join(literal(row[k]) for k in account_fields)
    event_values = ", ".join(map(literal, (
        row["id"], "ADMIN_BOOTSTRAP", "SUCCESS", row["created_at"], GENESIS, event_mac,
    )))
    sql = f"""-- SignSecure first activation for project {PROJECT_REF}.
-- PRIVATE: contains password verifiers and account metadata. Do not commit or share.
-- Run once in that project's authenticated SQL Editor.
BEGIN;
SET LOCAL standard_conforming_strings = on;
SELECT pg_advisory_xact_lock(734085271);
DO $guard$
BEGIN
  IF current_user <> 'postgres' THEN
    RAISE EXCEPTION 'Run as project database owner';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_roles WHERE rolname = 'signsecure_app'
    AND NOT (rolcanlogin OR rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
  ) THEN RAISE EXCEPTION 'Expected unused restricted NOLOGIN role'; END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_namespace WHERE nspname = 'signsecure_private'
    AND pg_get_userbyid(nspowner) = 'signsecure_app'
  ) THEN RAISE EXCEPTION 'Unexpected schema ownership'; END IF;
{checks}
END;
$guard$;
SET LOCAL ROLE signsecure_app;
INSERT INTO signsecure_private.master_key_check(id,key_mac)
VALUES (1, {literal(key_check)});
INSERT INTO signsecure_private.accounts({", ".join(account_fields)})
VALUES ({account_values});
INSERT INTO signsecure_private.security_events(user_id, action, outcome, timestamp, previous_mac, entry_mac)
VALUES ({event_values});
RESET ROLE;
ALTER ROLE signsecure_app LOGIN PASSWORD {literal(scram_verifier(runtime_password))};
COMMIT;
"""
    return env, sql


def write_private(path, contents):
    fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as file:
            file.write(contents)
            file.flush()
            os.fsync(file.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def main():
    env_path = PROJECT_ROOT / ".env"
    sql_path = PROJECT_ROOT / "cloud_activation.sql"
    if env_path.exists() or sql_path.exists():
        print("An activation file already exists. Preserve it; do not regenerate credentials.")
        return 1
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("Use an interactive trusted terminal.")
        return 1
    print("SignSecure cloud setup: private first Super Admin and deployment configuration.")
    print("This prepares local files only. It does NOT contact or modify your database.")
    try:
        username = input("Admin username: ").strip()
        name = input("Full name: ").strip()
        email = input("Email: ").strip()
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("New admin password (12+ characters; 16+ recommended): ")
            if password != getpass.getpass("Confirm password: "):
                raise ValueError("Passwords do not match.")
        env, sql = make_bundle(
            username, name, email, password,
            runtime_password=secrets.token_urlsafe(32), master=secrets.token_hex(32),
        )
        write_private(env_path, env)
        try:
            write_private(sql_path, sql)
        except BaseException:
            env_path.unlink(missing_ok=True)
            raise
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.")
        return 1
    except (ValueError, getpass.GetPassWarning) as exc:
        print(str(exc))
        return 1
    except OSError:
        print("Could not save setup files. Check folder permissions.")
        return 1
    print("Prepared .env and cloud_activation.sql in this folder. Keep both private.")
    print("Follow README 'Cloud-only activation' before deploying.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
