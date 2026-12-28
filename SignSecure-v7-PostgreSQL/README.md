# SignSecure V7 — cryptographic digital signatures with PostgreSQL

A local Streamlit project for registered signers, public verification and Super Admin monitoring. V7 implements the mentor's three requested updates:

1. **Cryptographic signature only.** No signature photo. The signer uses an encrypted RSA-3072 private key to embed a CMS RSA-PSS/SHA-256 signature in the PDF; the visible signature widget displays the certificate signer and signing time on the last page. Reserve blank space in that corner. The original PDF bytes are retained as its first revision.
2. **Automatic verification.** The recipient uploads only the signed PDF and presses Verify. The service computes SHA-256 over the complete received file, finds its PostgreSQL registry entry automatically, validates the embedded signature against its registered certificate and fingerprint, checks MAC-protected registry integrity, and checks current signer approval and key revocation. No manual verification code, JSON sidecar, or signature photo.
3. **PostgreSQL.** Runtime persistence uses native PostgreSQL and psycopg3, with relational constraints, indexed digest lookup and parameter-bound queries. There is no SQLite runtime fallback. The optional migration tool reads the previous V6 SQLite file only to import existing data.

## Install on Windows

Extract V7 into a new folder. Open PowerShell in the folder containing `app.py`.

### 1. Install Python dependencies
```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```
Use Python 3.11 or 3.12 if your machine has several Python versions.

### 2. Install PostgreSQL
Get PostgreSQL and pgAdmin from https://www.postgresql.org/download/windows/. Use the default local port 5432 unless already occupied.
Follow [docs/postgresql_setup.md](docs/postgresql_setup.md) to create a dedicated non-superuser role `signsecure_app` and a database `signsecure` owned by that role. This is separate from the application's Super Admin.

### 3. Configure the database
```powershell
.\.venv\Scripts\python.exe configure_database.py
```
The script verifies PostgreSQL connectivity and writes an ignored local .env containing the database connection. It prompts with hidden password input. No default database password is shipped.

### 4. Create the first Super Admin (fresh setup)
```powershell
.\.venv\Scripts\python.exe bootstrap_admin.py
```
Enter your chosen username, name, email, and new password. No default admin credentials. The bootstrap is terminal-only, and refuses to create a second admin.

**If retaining V6 accounts and documents**, skip bootstrap and instead follow the migration section below.

### 5. Run the website
```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1
```
Open http://127.0.0.1:8501. Use the shared Login page with your normal or administrator credentials.

## User roles and workflow
- Guest: Verify, Login, Create account.
- Signer: wait for Super Admin approval, log in, generate an RSA signing key using a separate passphrase, upload PDF, sign, download, send signed PDF. Personal documents, keys, activity and account settings remain isolated.
- Super Admin: account approval, create users, suspend/reactivate, reset passwords, dashboard, document metadata, key fingerprints/revocation, verification logs, audit, alerts, security settings. No administrator authorization to download signer PDFs or use signer private keys. Password-only shared login, no MFA, as previously requested.
- Verification status: VALID means registered file, embedded cryptographic signature, certificate and live signer/key checks passed. INVALID means unregistered, modified or invalid PDF. REVOKED means the approved signer or key is no longer accepted. It does not certify an independently verified person.

## Optional V6 to V7 migration

Back up V6 completely; stop V6 before import. Install/configure PostgreSQL in V7 but do not launch V7 or run bootstrap yet. V7 needs an empty database and a fresh keys/ folder (only .gitkeep). Then run:

```powershell
.\.venv\Scripts\python.exe migrate_v6.py "C:\Users\YOUR_NAME\Downloads\SignSecure-v6-admin-portal"
```

Replace the quoted path with your actual V6 extracted directory containing data/audit.db and keys/v5-master.key. This read-only source import preserves account IDs, passwords, approvals, administrator role, encrypted signing keys, document registry and encrypted signed PDFs, policy and audit history. It discards old sessions and throttles. Old signed PDFs may still show their original V6 handwritten image/code; they are not changed, and the imported registered file can be verified by uploading it alone. For V7 appearance, sign an unsigned original in V7. Documents without authenticated ownership records remain unverifiable. Custom V6 storage paths require arranging the backed-up data and keys in the standard layout first.

Migration is supplied but needs validation against your real PostgreSQL database; an interrupted import may leave copied keys in the target, so preserve them until the database result is checked; keep V6 intact until you have confirmed your accounts and PDFs. If setup fails or V7 was already initialized, use a fresh dedicated database and fresh key directory; never delete a working database to retry.

## Tests

```powershell
.\.venv\Scripts\python.exe -m unittest tests.test_embedded_workflow -v
```

For full server integration tests, create a dedicated test PostgreSQL database and set `SDS_TEST_DATABASE_URL` as described in [docs/postgresql_setup.md](docs/postgresql_setup.md). Then:
```powershell
.\.venv\Scripts\python.exe -m pytest -q
```
Tests check actual CMS signing, automatic verification, tampering, revocation, role checks, encrypted storage, login throttles and audits. Missing PostgreSQL or pyHanko causes dependent tests to skip, rather than pass.

## Scope and security limits
Locally trusted self-issued certificates are not public CA certificates or qualified legal identity credentials. Signing time is local system time, not trusted timestamp authority. No MFA by V6 preference; use a unique strong password. Admin reset can enable impersonation and creation of a new key, but not unlock the existing encrypted key. A privileged operating-system or database operator can bypass application-role boundaries; protect .env, keys/ and PostgreSQL backups. Metadata (filenames/hashes) is visible to admin. The global transaction lock preserves local concurrency ordering, but limits throughput. PDF parser checks reduce risk without providing a security sandbox. No public deployment is configured. Keep localhost only. Changing any bytes after signing causes automatic verification to reject the file; even benign post-sign processing may invalidate it. Old V6 keys and migrated backups may contain secrets; do not commit them.
