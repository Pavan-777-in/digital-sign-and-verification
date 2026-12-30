# SignSecure V8 — Supabase PostgreSQL

Cryptographic RSA-3072/RSA-PSS/SHA-256 PDF signing, automatic PDF-only verification, admin-approved individual accounts, and a metadata-only Super Admin portal. The application uses direct server-side PostgreSQL over verified TLS with the pure-Python pg8000 driver (no libpq.dll or local PostgreSQL installation).

## Windows / local setup

1. Use the dedicated SignSecure Supabase project, or create a new dedicated project. Wait until healthy.
2. In the project click **Connect → Session pooler** (port 5432). Copy the URI with its password placeholder unchanged. The provisioning script prompts for your password separately and URL-encodes it automatically. Do not paste credentials into GitHub, chats, or screenshots.
3. Open PowerShell in this application folder and run:
   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   .\.venv\Scripts\python.exe provision_supabase.py
   ```
   The one-time provisioning script prompts for the owner URI privately, creates the dedicated non-superuser `signsecure_app` role and private schema (or activates a pre-provisioned, unused NOLOGIN role), and saves the generated runtime URI and master key to local ignored `.env`. If you already have a runtime role, instead use `configure_database.py` with its URI and original master key. If TLS trust fails, obtain the official root certificate from Supabase and set SDS_SSL_ROOT_CERT to its local path before running the script. Do not disable verification.
4. Run ` .\.venv\Scripts\python.exe bootstrap_admin.py ` to create the first Super Admin once; choose a unique password. For an existing registry, retain its administrator.
5. Run ` .\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1 `.

## First-time activation of the configured SignSecure project

The hosted project `pkfbjsshsgkuncoicevv` already has all eleven tables and a restricted NOLOGIN role. Do not run the baseline migration again. The CLI configuration and exact recorded migration are in the repository's root `supabase/` folder. The configuration is for local CLI use, not a snapshot of hosted settings; do not push it without reviewing the differences.

Run the provisioning script in the application folder only after authorizing activation of the hosted database login. It generates the database credential and the persistent master key in the ignored local .env; the owner password is not saved. Keep both generated values secure. To copy the generated values directly to Streamlit Secrets without displaying them in PowerShell, run `Get-Content -Raw .env | Set-Clipboard`. Open Streamlit app Settings → Secrets, paste, save, then clear your clipboard with `Set-Clipboard -Value ''`. Run `bootstrap_admin.py` once before exposing the app; never publish your database or admin credentials.

## Cloud-only activation (recommended if Windows has TLS errors)

This is an alternative to `provision_supabase.py` and `bootstrap_admin.py`, only for the empty pre-provisioned SignSecure project. It does not connect directly to PostgreSQL from your PC. It creates the first admin in a trusted terminal, generates a random database credential and master key, and prepares a guarded SQL transaction. The SQL contains password verifiers, not plaintext passwords or the master key. Both files are private and ignored by Git.

1. In the application folder, with the dependencies installed, run:
   ```powershell
   .\.venv\Scripts\python.exe prepare_cloud_setup.py
   ```
   Choose the username and password for the Super Admin yourself. Preserve the generated `.env` and `cloud_activation.sql`.
2. Open the [SignSecure SQL editor](https://supabase.com/dashboard/project/pkfbjsshsgkuncoicevv/sql/new), authenticated as the project owner. Copy the prepared SQL directly to your clipboard:
   ```powershell
   Get-Content -Raw .\cloud_activation.sql | Set-Clipboard
   ```
   Paste into a new query and run it **once**, only in project `pkfbjsshsgkuncoicevv`. The transaction refuses to overwrite a used registry or active role, and inserts the initial administrator, master-key check and audit event together with role activation. This is a one-time credential setup, not a schema migration. Do not rerun it after success.
3. Copy the secrets straight to your clipboard (never paste into chat or GitHub):
   ```powershell
   Get-Content -Raw .\.env | Set-Clipboard
   ```
   In [Streamlit Community Cloud](https://share.streamlit.io/), select your existing SignSecure app → Settings → Secrets, paste the two values, save and reboot the app. Clear the clipboard with `Set-Clipboard -Value ''`. Back up the `.env` securely. Never expose the setup SQL to others.
4. Open the public app. Verify that the public verification/login/register page loads, then log in with the Super Admin username and password you chose. Do not run either original provisioning script as well. If you need to run the app locally later, fix your trusted TLS certificate before connecting.

### Certificate trust

The Python database driver now uses a maintained public CA bundle and verifies the server hostname. If your network sends an untrusted certificate, do not disable verification or import an unknown CA. Obtain the official certificate from [Supabase database settings](https://supabase.com/dashboard/project/pkfbjsshsgkuncoicevv/database/settings). On a trusted terminal use `$env:SDS_SSL_ROOT_CERT = (Resolve-Path .\supabase-ca.crt).Path` if you saved it under that name. For a hosted deployment use the optional `SDS_SSL_ROOT_CERT_PEM` Streamlit secret containing the authentic PEM certificate in a TOML multiline string instead of a device-specific file path. Configure only one of these CA options. Do not set any CA override unless needed. The app logs a safe category for setup errors; it never prints the database connection URI or master key.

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
