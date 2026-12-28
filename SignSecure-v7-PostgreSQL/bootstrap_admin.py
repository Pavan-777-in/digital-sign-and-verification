"""Run from a trusted terminal once. Never put credentials in command arguments."""
import getpass
import sys
import warnings
from src.security.service import SecurityService, AccessDenied

def main():
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("Use an interactive terminal. Redirected input is not supported.")
        return 1
    try:
        service=SecurityService()
    except Exception:
        print("PostgreSQL or key storage is unavailable. Configure the Supabase database and server master key first.")
        return 1
    print("SignSecure V8 — first Super Admin setup")
    try:
        username=input("Admin username: ").strip()
        full_name=input("Full name: ").strip()
        email=input("Email: ").strip()
        with warnings.catch_warnings():
            warnings.simplefilter("error",getpass.GetPassWarning)
            password=getpass.getpass("Admin password (12+ characters; 16+ recommended): ")
            confirm=getpass.getpass("Confirm password: ")
        if password!=confirm:
            print("Passwords do not match. No administrator created.")
            return 1
        service.bootstrap_admin(username,full_name,email,password)
    except (ValueError,AccessDenied,getpass.GetPassWarning) as exc:
        print(str(exc)); return 1
    except (KeyboardInterrupt,EOFError):
        print("\nSetup cancelled."); return 1
    print("Super Admin created. Log in on the application's shared login page.")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
