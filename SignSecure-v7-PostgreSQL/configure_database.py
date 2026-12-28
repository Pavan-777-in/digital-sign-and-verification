"""Save a verified local PostgreSQL connection in .env without echoing its password."""
import getpass
import os
from pathlib import Path
import sys
from urllib.parse import quote
import warnings
from src.config import PROJECT_ROOT

def main():
    import psycopg
    if not sys.stdin.isatty():
        print("Use an interactive PowerShell or terminal."); return 1
    target=PROJECT_ROOT/".env"
    if target.exists():
        print("Existing .env found. To avoid overwriting working credentials, back it up and rename it before configuring again.")
        return 1
    print("SignSecure V7 — PostgreSQL connection setup")
    try:
        host="127.0.0.1"
        port=int(input("PostgreSQL port [5432]: ").strip() or "5432")
        if not 1<=port<=65535: raise ValueError("Invalid PostgreSQL port.")
        db=input("Database name [signsecure]: ").strip() or "signsecure"
        user=input("Database username [signsecure_app]: ").strip() or "signsecure_app"
        with warnings.catch_warnings():
            warnings.simplefilter("error",getpass.GetPassWarning)
            password=getpass.getpass("Database role password: ")
        if not password: raise ValueError("Database password is required.")
        dsn=f"postgresql://{quote(user,safe='')}:{quote(password,safe='')}@{host}:{port}/{quote(db,safe='')}"
        with psycopg.connect(dsn,connect_timeout=5) as c:
            role=c.execute("SELECT rolsuper FROM pg_roles WHERE rolname=current_user").fetchone()
            if role and role[0]: raise ValueError("Use a dedicated non-superuser database role, not postgres.")
            c.execute("SELECT 1")
        fd=os.open(str(target),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            f.write("SDS_DATABASE_URL="+dsn+"\n")
        print("Database connection successful. Configuration saved in .env.")
        return 0
    except (KeyboardInterrupt,EOFError):
        print("\nCancelled."); return 1
    except ValueError as exc:
        print(str(exc)); return 1
    except Exception:
        print("Connection failed. Start PostgreSQL and confirm the database, role, password and port in pgAdmin.")
        return 1
if __name__=="__main__": raise SystemExit(main())
