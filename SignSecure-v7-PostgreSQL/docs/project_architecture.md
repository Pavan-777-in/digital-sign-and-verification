# V8 architecture
Guest uploads a PDF → SHA-256 lookup in private Supabase PostgreSQL schema → pinned embedded CMS signature and registry/key/account checks → valid/invalid/revoked.
Signer logs in → approval/role/ownership check → passphrase-encrypted RSA key → embedded signature → encrypted PDF and audit entry.
Super Admin logs in → metadata-only monitoring, approvals, account management, reset, revocation and security policy.
Streamlit uses pg8000 over authenticated TLS; private key ciphertext and PDF ciphertext persist in PostgreSQL, while a 32-byte master key lives in server secrets. The app never exposes its database credentials or private schema through the Data API.
