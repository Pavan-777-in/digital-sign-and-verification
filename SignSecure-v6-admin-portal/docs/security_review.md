# V6 security review

Implemented: account approval / suspension / rejection, separate signer and Super Admin roles, server-side ownership checks, signed-in sessions, Argon2id passwords, persistent attempt limits, account/session MACs, one-time temporary credentials with enforced password change, separate encrypted signing PEMs, registry MACs, encrypted PDFs, audit MACs, metadata-only admin queries, CSV formula-injection mitigation and localhost-only configuration.

Residual risks: no MFA by approved design; password reuse, phishing, local denial of service, a malicious or compromised admin using password reset to impersonate a signer and create a new key, privileged OS access to files or master key, audit truncation/rollback without external anchoring, no independently verified identity, no externally trusted CA and no public deployment hardening. A public 12-character verification ID does not replace the RSA public key. Filenames and hashes remain visible to administrator. No guarantee of zero vulnerabilities or a formal penetration test.

Tests are described in README. Verification of an actual embedded CMS signature requires pyHanko. This package is a local student project and must not be deployed publicly without a separate security/deployment review.
