"""PDF + 12-character code only. Previous detached JSON modules are unchanged for compatibility."""
import hmac
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from src.config import MAX_PDF_BYTES
from src.core.hashing import sha256_hex
from src.core.key_management import load_private_key, public_key_fingerprint, load_public_key
from src.core.pdf_handler import read_pdf
from src.core.pdf_certificate import issue_certificate
from src.core.embedded_pdf import prepare_signature_page, embed_pdf_signature, validate_embedded_signature
from src.database.signature_record_store import get_signer
from src.database.signed_document_store import new_code, normalize_code, save_signed_document, get_signed_document
from src.database.audit_manager import log_event

MAX_SIGNED_BYTES = MAX_PDF_BYTES + 2 * 1024 * 1024


def sign_pdf_document(pdf_bytes, document_name, signer_id, passphrase, db_path=None, keys_dir=None, *, signature_image=None):
    read_pdf(pdf_bytes)
    if not isinstance(document_name, str) or not document_name or len(document_name) > 255:
        raise ValueError("Invalid document file name.")
    signer = get_signer(signer_id, db_path)
    if not signer:
        raise ValueError("Signer not registered.")
    private_key = load_private_key(signer_id, passphrase, keys_dir)
    if public_key_fingerprint(private_key.public_key()) != signer["fingerprint"]:
        raise ValueError("The private key does not match the registered signer.")
    cert = issue_certificate(private_key, signer["signer_name"])
    code = new_code()
    prepared = prepare_signature_page(pdf_bytes, signature_image, code)
    signed = embed_pdf_signature(prepared, private_key, cert, code)
    if len(signed) > MAX_SIGNED_BYTES:
        raise ValueError("Signed PDF is too large.")
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    # Never issue a verification code for an artifact we cannot independently verify.
    if not validate_embedded_signature(signed, cert_der, code):
        raise ValueError("Generated PDF signature did not pass validation. No code was issued.")
    digest = sha256_hex(signed)
    save_signed_document(code, signer_id, document_name, sha256_hex(pdf_bytes), digest, cert_der, db_path)
    log_event("SIGN", signer_id, document_name, digest, "SIGNED", db_path)
    return {"pdf": signed, "code": code, "filename": Path(document_name).stem + "_Signed.pdf"}


def verify_pdf_document(pdf_bytes, code, db_path=None):
    record = None
    digest = None
    result = {"status": "TAMPERED/INVALID", "reason": "Verification failed."}
    try:
        if not isinstance(pdf_bytes, bytes) or not pdf_bytes.startswith(b"%PDF-") or len(pdf_bytes) > MAX_SIGNED_BYTES:
            raise ValueError("Invalid or oversized PDF.")
        digest = sha256_hex(pdf_bytes)
        record = get_signed_document(normalize_code(code), db_path)
        if record is None:
            raise ValueError("Unknown verification code on this server.")
        if not hmac.compare_digest(digest, record["signed_sha256"]):
            raise ValueError("This PDF does not match the signed document for this code. It was modified or is the wrong file.")
        cert = x509.load_der_x509_certificate(record["cert_der"])
        registered_key = load_public_key(record["public_key_pem"].encode("ascii"))
        expected = public_key_fingerprint(registered_key)
        if expected != record["fingerprint"] or public_key_fingerprint(cert.public_key()) != expected:
            raise ValueError("The signing certificate does not match the trusted signer.")
        if not validate_embedded_signature(pdf_bytes, record["cert_der"], record["verification_code"]):
            raise ValueError("The embedded PDF signature is invalid or untrusted.")
        result.update(status="VALID", reason="Embedded signature and exact signed PDF bytes verified.",
                      signer=record["signer_name"], signed_at=record["created_at"],
                      document=record["document_name"], fingerprint=expected)
    except (ValueError, TypeError) as exc:
        result["reason"] = str(exc)
    except Exception:
        # Fail closed for malformed PDFs, missing crypto dependency, validation or storage failures.
        result["reason"] = "Verification could not be completed. Check the application's dependencies and database."
    log_event("VERIFY", record["signer_id"] if record else None,
              record["document_name"] if record else None, digest, result["status"], db_path)
    return result
