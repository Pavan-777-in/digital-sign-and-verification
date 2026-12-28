"""Configure Supabase through a hidden terminal prompt. Never commit .env."""
import getpass
import os
import secrets
import sys
import warnings
from src.config import PROJECT_ROOT
from src.database.database import connect, connection_parameters

def main():
    target=PROJECT_ROOT/".env"
    if target.exists():
        print("Existing .env found. Back it up before configuring again.");return 1
    if not sys.stdin.isatty():
        print("Use an interactive terminal.");return 1
    print("Supabase Dashboard → Connect → Session pooler (port 5432).")
    print("Replace the password placeholder with your actual URL-encoded database password.")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error",getpass.GetPassWarning)
            dsn=getpass.getpass("Paste the PostgreSQL URI (hidden): ").strip()
            existing=getpass.getpass("Existing 64-hex master key (leave blank ONLY for a new installation): ").strip()
        connection_parameters(dsn)
        with connect(dsn) as c:
            if c.execute("SELECT 1 AS ok").fetchone()["ok"] != 1:
                raise RuntimeError("Connection test failed.")
            if c.execute("SELECT to_regclass('signsecure_private.accounts') AS present").fetchone()["present"] and not existing:
                raise ValueError("Existing registry detected. Supply its original master key.")
        key=existing or secrets.token_hex(32)
        if len(key)!=64 or len(bytes.fromhex(key))!=32: raise ValueError("Master key must contain exactly 64 hex characters.")
        if any(ch in dsn for ch in ("\r","\n","'","\"")): raise ValueError("URL-encode special characters in the URI.")
        fd=os.open(str(target),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w",encoding="utf-8") as file:
            file.write(f"SDS_DATABASE_URL='{dsn}'\nSDS_MASTER_KEY='{key}'\n")
        print("Connection successful. Configuration saved in .env. Back up the master key securely.")
        return 0
    except (KeyboardInterrupt,EOFError):
        print("Cancelled.");return 1
    except Exception:
        print("Configuration failed. Check the Session pooler URI, password, TLS certificate and original master key.")
        return 1
if __name__=="__main__":raise SystemExit(main())
