"""Optional offline import of a stopped V6 project into an EMPTY PostgreSQL database.

SQLite is used only to read the old source file. V7 runtime never uses it.
"""
import argparse
import contextlib
import hmac
import os
from pathlib import Path
import sqlite3
from src.config import KEYS_DIR
from src.database.database import connect
from src.database.security_schema import initialize_security
from src.security.crypto import account_mac
from src.core.key_management import validate_signer_id

TABLES = {
    "signers": ("signer_id","signer_name","algorithm","public_key_pem","fingerprint","registered_at"),
    "accounts": ("id","username","display_name","password_hash","created_at","email","role","status","must_change","account_mac"),
    "signed_documents": ("document_id","signer_id","document_name","original_sha256","signed_sha256","cert_der","created_at"),
    "account_keys": ("signer_id","user_id","revoked_at","key_mac"),
    "account_documents": ("document_id","user_id","ciphertext","byte_count","download_name","registry_mac"),
    "audit_history": ("id","signer","document_name","document_hash","action","verification_status","timestamp","previous_hash","entry_hash"),
    "security_events": ("id","user_id","action","outcome","timestamp","previous_mac","entry_mac"),
    "security_policy": ("id","idle_seconds","login_attempts","policy_mac"),
}

def legacy_columns(columns):
    return tuple("verification_code" if v=="document_id" else v for v in columns)

def migrate(source,keys_dir=KEYS_DIR,db_url=None):
    source=Path(source).resolve()
    keys_dir=Path(keys_dir).resolve()
    old_db=source/"data"/"audit.db"
    old_keys=source/"keys"
    if not old_db.is_file() or not (old_keys/"v5-master.key").is_file():
        raise ValueError("V6 data/audit.db or keys/v5-master.key is missing. Restore the complete backup.")
    if keys_dir==old_keys.resolve():
        raise ValueError("V7 must have its own separate key directory.")
    if len((old_keys/"v5-master.key").read_bytes())!=32:
        raise ValueError("V6 master key is invalid.")
    keys_dir.mkdir(parents=True,exist_ok=True,mode=0o700)
    if any(p.name!=".gitkeep" for p in keys_dir.iterdir()):
        raise ValueError("V7 keys directory is not empty. Use a fresh V7 folder/key directory.")
    initialize_security(db_url)
    try:
        with contextlib.closing(sqlite3.connect(old_db.as_uri()+"?mode=ro",uri=True)) as old:
            old.row_factory=sqlite3.Row
            old.execute("PRAGMA query_only=ON")
            old.execute("BEGIN")
            if old.execute("PRAGMA quick_check").fetchone()[0]!="ok" or old.execute("PRAGMA foreign_key_check").fetchone():
                raise ValueError("Source V6 database integrity check failed.")
            for row in old.execute("SELECT * FROM accounts"):
                if not hmac.compare_digest(account_mac(old_keys,row),row["account_mac"]):
                    raise ValueError("V6 account MAC mismatch. Check original key backup.")
            # Hold exclusive app transaction until import and key copy complete.
            with connect(db_url) as c:
                for table in (*TABLES,"sessions","throttles"):
                    if c.execute(f"SELECT EXISTS(SELECT 1 FROM {table}) AS present").fetchone()["present"]:
                        raise ValueError("Target database is not empty. Create a new dedicated PostgreSQL database.")
                files=["v5-master.key"]
                for row in old.execute("SELECT signer_id FROM account_keys"):
                    files.append(validate_signer_id(row["signer_id"])+".pem")
                for name in files:
                    path=old_keys/name
                    if not path.is_file():
                        raise ValueError("A V6 signing key file is missing. Restore the complete backup.")
                    dest=keys_dir/name
                    fd=os.open(str(dest),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                    with os.fdopen(fd,"wb") as handle: handle.write(path.read_bytes())
                counts={}
                for table,columns in TABLES.items():
                    select=", ".join(legacy_columns(columns))
                    insert=f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({', '.join(['%s']*len(columns))})"
                    counts[table]=0
                    for row in old.execute(f"SELECT {select} FROM {table}"):
                        c.execute(insert,tuple(row))
                        counts[table]+=1
                for table in ("audit_history","security_events"):
                    c.execute(f"SELECT setval(pg_get_serial_sequence('{table}','id'),GREATEST(COALESCE(MAX(id),0),1),MAX(id) IS NOT NULL) FROM {table}")
        return counts
    except BaseException:
        # Retain copied keys on uncertain commit; deleting them could make a
        # committed import unrecoverable. Source backup is always unchanged.
        raise

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source",help="Path to the extracted, stopped V6 project (contains data and keys)")
    args=parser.parse_args()
    try:
        counts=migrate(args.source)
    except ValueError as exc:
        print(str(exc));return 1
    except Exception:
        print("Migration failed. No intentional source changes were made. Check PostgreSQL, V6 schema, and keys. Copied target keys may remain; inspect the target before retrying.")
        return 1
    print("Migration completed. Imported accounts:",counts["accounts"],"; documents:",counts["signed_documents"])
    print("Sessions and throttles were not imported. Log in with your existing credentials.")
    return 0
if __name__=="__main__":raise SystemExit(main())
