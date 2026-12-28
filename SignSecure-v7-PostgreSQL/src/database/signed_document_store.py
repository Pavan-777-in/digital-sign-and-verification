"""Internal identifiers and automatic digest-indexed document lookup."""
import re
import uuid
from datetime import datetime, timezone
from src.database.database import connect

def new_document_id():
    return uuid.uuid4().hex

def normalize_document_id(value):
    # Legacy IDs supported only for internal records imported from V6.
    if not isinstance(value,str) or not re.fullmatch(r"(?:[0-9a-f]{32}|[0-9ABCDEFGHJKMNPQRSTVWXYZ]{12})",value):
        raise ValueError("Invalid internal document identifier.")
    return value

def save_signed_document(document_id, signer_id, document_name, original_hash, signed_hash, cert_der, db_url=None):
    with connect(db_url) as conn:
        conn.execute("""INSERT INTO signed_documents
            (document_id,signer_id,document_name,original_sha256,signed_sha256,cert_der,created_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s)""",
            (normalize_document_id(document_id),signer_id,document_name,original_hash,signed_hash,cert_der,
             datetime.now(timezone.utc).isoformat()))

def get_signed_document_by_digest(digest, db_url=None):
    with connect(db_url) as conn:
        rows=conn.execute("""SELECT d.*,s.signer_name,s.fingerprint,s.public_key_pem
            FROM signed_documents d JOIN signers s ON d.signer_id=s.signer_id
            WHERE d.signed_sha256=%s LIMIT 2""",(digest,)).fetchall()
    # Multiple conflicting rows should fail closed rather than select one arbitrarily.
    return dict(rows[0]) if len(rows)==1 else None
