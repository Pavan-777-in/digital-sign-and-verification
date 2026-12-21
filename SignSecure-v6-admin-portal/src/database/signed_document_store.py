"""Persistent verification IDs; trust is derived from the existing signer registry."""
import re
import secrets
from datetime import datetime, timezone
from src.database.database import connect

# 60 bits of randomness; not a credential or a full cryptographic key.
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CODE = re.compile(r"^[0-9ABCDEFGHJKMNPQRSTVWXYZ]{12}$")


def normalize_code(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Enter a 12-character verification code.")
    code = value.strip().upper()
    if not CODE.fullmatch(code):
        raise ValueError("Enter the 12-character code shown on the signed PDF.")
    return code


def new_code():
    return "".join(secrets.choice(ALPHABET) for _ in range(12))


def save_signed_document(code, signer_id, document_name, original_hash, signed_hash, cert_der, db_path=None):
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO signed_documents
            (verification_code, signer_id, document_name, original_sha256, signed_sha256, cert_der, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (normalize_code(code), signer_id, document_name, original_hash, signed_hash, cert_der,
             datetime.now(timezone.utc).isoformat()),
        )


def get_signed_document(code, db_path=None):
    with connect(db_path) as conn:
        row = conn.execute(
            """SELECT d.*, s.signer_name, s.fingerprint, s.public_key_pem
            FROM signed_documents d JOIN signers s ON d.signer_id=s.signer_id
            WHERE d.verification_code=?""", (normalize_code(code),)
        ).fetchone()
    return dict(row) if row else None
