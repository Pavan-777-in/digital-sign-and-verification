# SignSecure V6 architecture

## Public and private routes

Guest → Verify PDF + code (no login), Login, Create account.
Create account → Pending → Super Admin approve/reject.
Shared login → Backend validates username/password, role, approval status, session MAC and timeout.
Approved signer → Personal workspace → Encrypted signing key + uploaded PDF/image → embedded signature and code → encrypted stored PDF → owner-only download.
Super Admin → Backend role check → approvals, user management, registry metadata, audit/verification/security monitoring and policy. Admin role cannot use signer routes.

A user created or reset by the admin receives a random temporary password. Existing sessions are deleted and only password change/logout are allowed until it is replaced. Super Admin itself is created through the interactive terminal script, not a browser route.

## Storage
SQLite stores account status, role, salted password hash plus account MAC; session token hashes and MACs; owned signing key public metadata; signed document metadata and AES-GCM ciphertext; keyed audit events; throttles and bounded policies. Private keys reside in keys/ encrypted with user passphrase. Master key resides in keys/v5-master.key (name retained for V5 migration). The app derives ownership from the authenticated session rather than trusting arbitrary IDs from UI widgets.

## Verification
The existing last page receives the signature image and random 12-character document code. pyHanko embeds the signature. Service validation checks the registered digest of the full signed PDF, certificate/public fingerprint, cryptographic signature and registry HMAC, and current approved account and nonrevoked key status. Verification does not return PDF content or identify arbitrary mismatched codes.

## Threat boundaries
Read README for residual local host compromise, password-only login, administrator reset trust, self-asserted identities, fixed-window denial of service and audit rollback/truncation risks. This is an educational localhost system rather than production PKI.
