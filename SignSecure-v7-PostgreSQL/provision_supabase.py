"""One-time provisioning of a least-privilege Supabase database role and private schema."""
import getpass
import os
import secrets
import sys
import warnings
from urllib.parse import urlsplit,urlunsplit,quote
from src.config import PROJECT_ROOT
from src.database.database import connect,connection_parameters

def main():
    target=PROJECT_ROOT/".env"
    if target.exists():
        print("Existing .env found. Use the existing configuration or back it up before retrying.");return 1
    if not sys.stdin.isatty():
        print("Use an interactive trusted terminal.");return 1
    print("Paste the Supabase Session pooler URI for the project database owner (postgres).")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error",getpass.GetPassWarning)
            admin_dsn=getpass.getpass("Owner connection URI (hidden): ").strip()
            existing=getpass.getpass("Existing master key for migration only (otherwise blank): ").strip()
        params,schema=connection_parameters(admin_dsn)
        if schema!="signsecure_private" or not params["user"].startswith("postgres.") or params["port"]!=5432:
            raise ValueError("Use the Supabase owner Session pooler URI.")
        if any(ch in admin_dsn for ch in ("\r","\n","'","\"")):
            raise ValueError("URL-encode special characters in the URI.")
        password=secrets.token_urlsafe(32)
        key=existing or secrets.token_hex(32)
        if len(key)!=64 or len(bytes.fromhex(key))!=32: raise ValueError("Invalid master key.")
        u=urlsplit(admin_dsn)
        user="signsecure_app."+params["user"].split(".",1)[1]
        runtime=urlunsplit((u.scheme,quote(user,safe="")+":"+quote(password,safe="")+"@"+u.hostname+":5432",u.path,u.query,""))
        # Never overwrite an existing database role or registry.
        with connect(admin_dsn) as c:
            if c.execute("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='signsecure_app') AS present").fetchone()["present"]:
                raise ValueError("The role already exists; recover its credentials rather than overwriting it.")
            if c.execute("SELECT to_regnamespace('signsecure_private') AS present").fetchone()["present"]:
                raise ValueError("Private schema already exists; recover its configuration.")
            stmt=c.execute("SELECT format(%s::text,%s::text) AS ddl",("CREATE ROLE signsecure_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L",password)).fetchone()["ddl"]
            c.execute(stmt)
            c.execute("GRANT signsecure_app TO postgres")
            c.execute("CREATE SCHEMA signsecure_private AUTHORIZATION signsecure_app")
            c.execute("REVOKE ALL ON SCHEMA signsecure_private FROM PUBLIC, anon, authenticated, service_role")
        # Save the issued credential even if the subsequent pooler test fails; do not orphan the role.
        fd=os.open(str(target),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            f.write(f"SDS_DATABASE_URL='{runtime}'\nSDS_MASTER_KEY='{key}'\n")
        with connect(runtime) as c: c.execute("SELECT 1")
        print("Dedicated role and private schema created. Runtime connection verified. Back up .env securely.")
        return 0
    except (KeyboardInterrupt,EOFError):
        print("Cancelled.");return 1
    except Exception:
        print("Provisioning did not complete. Check the Supabase owner URI, permissions and connection. If .env exists, preserve it; a role may already have been created.")
        return 1
if __name__=="__main__":raise SystemExit(main())
