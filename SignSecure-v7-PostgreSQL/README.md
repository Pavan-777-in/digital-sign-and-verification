# SignSecure V8 — Supabase PostgreSQL

Cryptographic RSA-3072/RSA-PSS/SHA-256 PDF signing, automatic PDF-only verification, admin-approved individual accounts, and a metadata-only Super Admin portal. The application uses direct server-side PostgreSQL over verified TLS with the pure-Python pg8000 driver (no libpq.dll or local PostgreSQL installation).

## Windows / local setup

1. Use the dedicated SignSecure Supabase project, or create a new dedicated project. Wait until healthy.
2. In the project click **Connect → Session pooler** (port 5432). Use the URI, replacing the password placeholder with your URL-encoded database password. Do not paste credentials into GitHub, chats, or screenshots.
3. Open PowerShell in this application folder and run:
   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   .\.venv\Scripts\python.exe provision_supabase.py
   ```
   The one-time provisioning script prompts for the owner URI privately, creates the dedicated non-superuser `signsecure_app` role and private schema (or activates a pre-provisioned, unused NOLOGIN role), and saves the generated runtime URI and master key to local ignored `.env`. If you already have a runtime role, instead use `configure_database.py` with its URI and original master key. If TLS trust fails, obtain the official root certificate from Supabase and set SDS_SSL_ROOT_CERT to its local path before running the script. Do not disable verification.
4. Run ` .\.venv\Scripts\python.exe bootstrap_admin.py ` to create the first Super Admin once; choose a unique password. For an existing registry, retain its administrator.
5. Run ` .\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1 `.

## Deploy

Use Python 3.12, entry point `SignSecure-v7-PostgreSQL/app.py`, branch `main`. For Streamlit Community Cloud, add the following to the app's **Secrets** settings (not the repository):
```toml
SDS_DATABASE_URL = "your dedicated role's session pooler PostgreSQL URI"
SDS_MASTER_KEY = "your exact persistent 64-character hexadecimal master key"
```
For Docker, build from the repository root (`docker build -t signsecure .`), pass the two secrets via the hosting provider's secret manager, and route HTTPS to port 8501. The container has no persistent local-key dependency for new keys. Bootstrap the admin using the same secrets before exposing the application. Never use a privileged postgres account as the deployed runtime login. Do not expose the raw PostgreSQL URI or master key to a browser. The app uses its own authentication and authorization, not Supabase Auth.

## Security and data persistence

All app tables live in `signsecure_private`; RLS is enabled with no API policies and public/API role grants revoked. Do not expose this schema via the Data API. The dedicated role owns these tables so server-side SQL can operate after application-level authorization. User PDFs are AES-GCM encrypted; new private signing keys are encrypted with their separate passphrase and then encrypted with the server master key before database storage. The master key must stay constant across deployments and backups. Losing it makes encrypted data unavailable. Account and session MACs, registry MACs, password hashing, approval gates, role checks, and audit history are retained. The admin dashboard does not return signing-key ciphertext or PDF bytes.

Existing V6 data can be imported into an empty target with `migrate_v6.py "path-to-v6"` after provisioning with the original V6 master key (the hex encoding of the existing 32-byte key). Keep the complete original source backup. Old local V7 registries require an explicit migration of their master key and local signing PEMs; do not assume local keys are automatically uploaded.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```
For real PostgreSQL integration set SDS_TEST_DATABASE_URL to a dedicated test database URI; tests create and remove isolated schemas. GitHub Actions uses an ephemeral PostgreSQL database; it does not use production Supabase credentials.

## Limits

Self-issued certificates establish registered-key integrity, not government-certified identity. Password-only login is retained per project requirements; it is less resistant to account takeover. A database or host administrator with access to the master key is outside the application role boundary. Production needs HTTPS, rate limits at the hosting edge, backups, secret rotation planning, monitoring, independent review and real integration tests. Do not consider source changes alone proof of a live successful deployment.
