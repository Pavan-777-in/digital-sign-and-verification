import json
from io import BytesIO
from pypdf import PdfWriter
from src.core.document_signing import sign_document
from src.core.document_verification import verify_document


def test_valid_and_tampered(pdf_bytes, env):
    db, keys = env
    record = sign_document(pdf_bytes, "offer.pdf", "acme", "correct horse battery staple", db, keys)
    assert verify_document(pdf_bytes, record, db)["status"] == "VALID"
    writer = PdfWriter(); writer.add_blank_page(width=333, height=200)
    out = BytesIO(); writer.write(out)
    result = verify_document(out.getvalue(), record, db)
    assert result["status"] == "TAMPERED/INVALID"


def test_metadata_edit_and_untrusted_key(pdf_bytes, env):
    db, keys = env
    record = json.loads(sign_document(pdf_bytes, "offer.pdf", "acme", "correct horse battery staple", db, keys))
    record["signer_name"] = "Attacker"
    assert verify_document(pdf_bytes, json.dumps(record).encode(), db)["status"] == "TAMPERED/INVALID"
    record["signer_id"] = "unknown"
    assert verify_document(pdf_bytes, json.dumps(record).encode(), db)["status"] == "TAMPERED/INVALID"

def test_invalid_json_and_pdf(pdf_bytes, env):
    db, keys = env
    assert verify_document(pdf_bytes, b"not json", db)["status"] == "TAMPERED/INVALID"
    assert verify_document(b"broken", b"{}", db)["status"] == "TAMPERED/INVALID"
