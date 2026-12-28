# V7 architecture

Guest → Upload a signed PDF → SHA-256 digest → PostgreSQL indexed lookup → verify registered certificate and embedded full-file CMS signature → validate account/key MACs and approval/revocation → VALID / INVALID / REVOKED.

Signer → Shared login → approved signer account → key generation (RSA-3072, encrypted PEM) → PDF upload + signing-key passphrase → pyHanko CMS RSA-PSS/SHA-256 embedded in PDF + visible certificate panel → verify generated signature → PostgreSQL record + AES-GCM encrypted PDF + audit transaction → signed PDF download.

Super Admin → Same login → role enforced in service → approval queue, create user, password reset, suspend, key revoke, metadata-only documents, verification history, security events, security policy.

## PostgreSQL schema
accounts, sessions, signers, account_keys, signed_documents (internal UUID/document ID; SHA-256 index), account_documents (encrypted PDF), audit_history, security_events, throttles and security_policy. Parameter-bound native SQL. Every app transaction obtains a PostgreSQL transaction-scoped advisory lock to serialize security-state and audit updates. Database owner is a dedicated local non-superuser role. Internal document ID is not requested or displayed to a verifier; the lookup is entirely automatic.

## Trust
Self-issued local certificate is pinned to registered RSA key and MAC-protected document. Complete uploaded file must exactly match digest. No handwritten signature, public code or detached JSON artifact. A visible signature widget is only an appearance; the cryptographic CMS signature is the proof of integrity.
