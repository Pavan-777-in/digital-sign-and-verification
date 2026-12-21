# SignSecure V6 — Secure Digital Signature & Document Integrity Verification

Local Streamlit application for registered signers, public document verification and Super Admin oversight.

## Run on Windows (PowerShell)

1. Extract this ZIP into a **new** folder. Open PowerShell in that folder (the one containing `app.py`).
2. Create a virtual environment and install the dependencies:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

If `py` is unavailable, install Python 3.11+ or use `python -m venv .venv`.
3. Create your **first Super Admin** in the interactive terminal (no default password):

```powershell
.\.venv\Scripts\python.exe bootstrap_admin.py
```

Choose your username, full name, email and password. The password input is hidden. Use a unique strong password (16+ characters recommended; minimum 12). Do not share it. Setup refuses to create a second administrator.

4. Launch the website:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1
```

Open http://127.0.0.1:8501 if the browser does not open automatically. Use the same Login button for both roles. No authenticator or OTP is required.

## How it works

- **Guest:** Only Verify, Login and Create account. Upload the signed PDF and enter its 12-character verification code. No account needed for verification.
- **Signer:** Register with name, username, email and password; wait for the Super Admin to approve. Log in, create an encrypted signing key with a separate passphrase, upload a PDF and handwritten signature photo, then enter that key's passphrase. Download the single signed PDF. The image and code appear in the last page's bottom-right corner; reserve blank space. The PDF contains an embedded cryptographic signature. My Documents, My Keys, My Activity, Account Settings are isolated by account.
- **Super Admin:** Dashboard, approval queue, user management, create approved signer, reset password, document metadata, public-key fingerprint registry, verification logs, audit history, security alerts, bounded security settings and metadata CSV exports. Admin cannot download or modify users' PDFs through this application, access private key material or sign through the admin account. Creating/resetting users generates a one-time temporary password to communicate privately; the signer must change it before accessing their workspace.
- The 12-character code is a public document lookup ID, **not** a cryptographic public key; the real RSA public key is stored in the local registry. Verification compares the complete signed PDF SHA-256 digest, embedded signature, protected registry and current signer/key status. Suspended or pending signers' documents are not accepted until approval/reactivation; revoked keys are permanently rejected.

## Testing
```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Tests cover role isolation, guest denial, pending approval, rejected/suspended signers, session expiry, temporary passwords, throttling, key revocation, integrity MACs, PDF ownership and tampering. The actual embedded signature integration requires pyHanko; it is installed by requirements.txt.

## Upgrading from V5 (optional; not needed for a fresh installation)

Stop the V5 app. **Back up the entire V5 folder, especially data/ and keys/.** To retain V5 users, signing keys and documents, copy both V5 runtime `data/` and `keys/` into the extracted V6 folder before first use. Never copy only the database or regenerate the master key. When V6 initializes, it clears V5 sessions and removes obsolete MFA columns and recovery-code table from the live database, marks existing accounts pending, and preserves their existing username/password/key/document ownership; migrated accounts do not have email records. Reapprove previously trusted signers. Older pre-account documents with no authenticated ownership record cannot be verified under the V6 policy and must be re-signed. Backups may still contain old MFA material; protect or dispose of them appropriately. Migration requires SQLite 3.35+ (included with supported modern Python). V5 backups are needed for rollback; V6 is not backward-compatible.

## Security boundaries and limitations

- Password-only authentication is deliberately chosen for V6: it is less resistant to stolen credentials than MFA. Login uses salted Argon2id (32 MiB, 3 iterations); five attempts per username per 15 minutes and a global 60-attempt limit. Defaults: 30-minute idle timeout, eight-hour absolute limit. The admin may tighten idle and per-account attempt limits, not loosen beyond defaults. Fixed windows and global limits can cause local denial of service.
- Accounts and sessions are MAC-protected; every private operation checks live approval, role, and ownership. Temporary-password accounts can only change their credentials or log out. Suspension/reset/password change invalidates sessions. Key and document registry records are MAC-protected. Downloadable PDF copies are AES-GCM encrypted using the local master key. Signing PEMs are encrypted separately with the user's passphrase. Audit records are hash-linked and MAC-protected but not externally anchored. No raw credential is included in administrative exports.
- Admin password resets are inherently trusted: an administrator who knows a temporary password could impersonate a signer and generate a **new** key; the existing signer's encrypted PEM still requires its passphrase. Admin activities are logged. Do not hand out admin credentials.
- Public and admin document metadata includes filenames, signer names, verification codes and hashes. It is not PDF content. A signature image is visual only; assurance comes from the registered cryptographic signature. Names/email are self-asserted, not independently certified identities. Certificates are locally trusted, not public CA or legally qualified certificates.
- Local application only; keep the bind address 127.0.0.1. Do not expose to the Internet or allow untrusted operating-system users access to project files. A host administrator with database and master-key access can bypass application restrictions. Protect the storage directories using OS permissions and encrypted backups. Offline and backup copies cannot be remotely revoked. Streamlit is not an enterprise authorization gateway.
- Admin reports show the latest 5,000 records. No email delivery or automated external alerting is configured. No default administrator or runtime secrets are shipped.
