# PostgreSQL setup (Windows)

Install PostgreSQL for Windows with pgAdmin using https://www.postgresql.org/download/windows/.
Keep the PostgreSQL server bound locally; note the installation password for the postgres database administrator. The PostgreSQL password is NOT your SignSecure admin password.

## Create the dedicated role and database

1. Open pgAdmin 4, connect to your local server, and enter the PostgreSQL installer password.
2. Under the server, right-click **Login/Group Roles > Create > Login/Group Role**.
   - General / Name: `signsecure_app`.
   - Definition / Password: choose a strong, unique database password.
   - Privileges: Can login = Yes. Superuser, create role, create database, replication and bypass RLS = No.
   - Save.
3. Right-click **Databases > Create > Database**.
   - Database: `signsecure`.
   - Owner: `signsecure_app`.
   - Save.
4. Return to the V7 PowerShell and run `configure_database.py` using the virtual environment's Python. Enter the username and password from steps 2–3 (default port 5432).
5. If the app is starting from scratch, run `bootstrap_admin.py`. If migrating V6, run the migration instead **before** starting V7 or bootstrapping.

All credentials remain local. The app role is the owner of this dedicated database so it can create the schema; it is not a PostgreSQL superuser. For a production deployment prefer separate migration and runtime roles, TLS, a managed secrets store and an independent security review.

## Tests with a dedicated PostgreSQL database

Create a second database `signsecure_test`, owned by `signsecure_app`, using pgAdmin. Set the test connection environment variable to a libpq DSN for the test database only. Use a percent-encoded PostgreSQL URI if the password contains special characters, or retrieve it from your approved local secrets manager. Tests create and drop randomly named test schemas and never intentionally alter the app registry.

```powershell
$env:SDS_TEST_DATABASE_URL = 'postgresql://signsecure_app:YOUR_URL_ENCODED_TEST_PASSWORD@127.0.0.1:5432/signsecure_test'
.\.venv\Scripts\python.exe -m pytest -q
Remove-Item Env:SDS_TEST_DATABASE_URL
```

Avoid putting real credentials in your shell history; an alternative is to set the test DSN via the Windows environment-variable UI for the test session, then remove it. Without test DSN integration tests are skipped, not passed.
