"""One-time provisioning of a least-privilege Supabase database role and private schema."""
import getpass
import os
import secrets
import sys
import warnings
from urllib.parse import urlsplit,urlunsplit,quote
from src.config import PROJECT_ROOT
from src.database.database import connect,connection_parameters

def complete_owner_uri(template, password):
    """Replace Supabase's password placeholder without leaking raw credentials."""
    markers=("[YOUR-DATABASE-PASSWORD]","[YOUR-PASSWORD]")
    matches=[marker for marker in markers if marker in template]
    if len(matches)!=1 or template.count(matches[0])!=1:
        raise ValueError("Copy the Session pooler URI with its password placeholder.")
    if not password:
        raise ValueError("Database password is required.")
    return template.replace(matches[0],quote(password,safe=""))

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
            admin_dsn=getpass.getpass("Owner connection URI (hidden; password placeholder is OK): ").strip()
            if any(marker in admin_dsn for marker in ("[YOUR-DATABASE-PASSWORD]","[YOUR-PASSWORD]")):
                admin_dsn=complete_owner_uri(admin_dsn,getpass.getpass("Database password (hidden): "))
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
        # Accept only an unused, deliberately pre-provisioned NOLOGIN role,
        # or a completely fresh project. Never reset a live runtime credential.
        with connect(admin_dsn) as c:
            role=c.execute("""SELECT rolcanlogin, rolsuper, rolcreaterole, rolcreatedb,
                rolreplication, rolbypassrls FROM pg_roles WHERE rolname='signsecure_app'""").fetchone()
            namespace=c.execute("""SELECT pg_get_userbyid(nspowner) AS owner
                FROM pg_namespace WHERE nspname='signsecure_private'""").fetchone()
            if role or namespace:
                if (not role or not namespace or namespace["owner"]!="signsecure_app"
                    or any(role.values())):
                    raise ValueError("Existing runtime or unexpected ownership; recover credentials instead.")
                for table in ("accounts","master_key_check"):
                    if c.execute("SELECT to_regclass(%s) IS NOT NULL AS present",
                                 ("signsecure_private."+table,)).fetchone()["present"]:
                        if c.execute(f"SELECT EXISTS(SELECT 1 FROM signsecure_private.{table}) AS present").fetchone()["present"]:
                            raise ValueError("Existing registry must not be re-provisioned.")
                ddl="ALTER ROLE signsecure_app LOGIN PASSWORD %L"
            else:
                ddl="CREATE ROLE signsecure_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L"
            stmt=c.execute("SELECT format(%s::text,%s::text) AS ddl",(ddl,password)).fetchone()["ddl"]
            c.execute(stmt)
            if not role:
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
