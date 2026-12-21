"""Require exact PDF hash AND a valid signature against a registered trusted key."""
from src.core.pdf_handler import read_pdf
from src.core.hashing import sha256_hex
from src.core.signature_record import parse_record, canonical_payload
from src.core.digital_signature import verify_payload, algorithm_for_key
from src.core.key_management import public_key_fingerprint
from src.database.signature_record_store import get_signer, signer_public_key
from src.database.audit_manager import log_event
from src.utils.encoding import from_b64


def verify_document(pdf_bytes: bytes, signature_json: bytes, db_path=None) -> dict:
    digest = sha256_hex(pdf_bytes) if isinstance(pdf_bytes, bytes) else None
    record = None
    result = {"status": "TAMPERED/INVALID", "reason": "Verification failed", "digest": digest}
    try:
        read_pdf(pdf_bytes)
        record = parse_record(signature_json)
        signer = get_signer(record["signer_id"], db_path)
        if signer is None:
            raise ValueError("Signer key is not registered/trusted on this machine")
        key = signer_public_key(record["signer_id"], db_path)
        if record["public_key_fingerprint"] != public_key_fingerprint(key):
            raise ValueError("Public key fingerprint differs from registered trusted key")
        if record["algorithm"] != algorithm_for_key(key):
            raise ValueError("Signature algorithm does not match the registered key")
        if record["signer_name"] != signer["signer_name"]:
            raise ValueError("Signer metadata does not match registered signer")
        if not verify_payload(key, canonical_payload(record), from_b64(record["signature"])):
            raise ValueError("Signature invalid or record metadata modified")
        if digest != record["document_sha256"]:
            raise ValueError("Document contents changed after signing")
        result = {"status": "VALID", "reason": "Trusted signature and exact PDF hash match", "digest": digest,
                  "signer": record["signer_name"], "fingerprint": signer["fingerprint"]}
    except (ValueError, LookupError, TypeError) as exc:
        result["reason"] = str(exc)
    finally:
        log_event("VERIFY", record.get("signer_id") if record else None,
                  record.get("document_name") if record else None, digest,
                  result["status"], db_path)
    return result
