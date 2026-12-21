import json
from src.core.document_signing import sign_document
from src.core.hashing import sha256_hex

def test_sign_record_does_not_expose_secrets(pdf_bytes, env):
    database, keys = env
    original = pdf_bytes[:]
    result = sign_document(pdf_bytes, "offer.pdf", "acme", "correct horse battery staple", database, keys)
    record = json.loads(result)
    assert pdf_bytes == original
    assert record["document_sha256"] == sha256_hex(pdf_bytes)
    assert record["signer_name"] == "ACME Corp"
    assert "private_key" not in record and b"passphrase" not in result
