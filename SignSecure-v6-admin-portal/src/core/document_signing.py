"""Sign PDFs using a locally encrypted, registered private key."""
from src.core.pdf_handler import read_pdf
from src.core.hashing import sha256_hex
from src.core.key_management import load_private_key, public_key_fingerprint
from src.core.digital_signature import algorithm_for_key, sign_payload
from src.core.signature_record import canonical_payload, new_record, encode_record
from src.database.signature_record_store import get_signer
from src.database.audit_manager import log_event
from src.utils.encoding import to_b64


def sign_document(pdf_bytes: bytes, document_name: str, signer_id: str, passphrase: str, db_path=None, keys_dir=None):
    read_pdf(pdf_bytes)
    if not document_name or len(document_name) > 255:
        raise ValueError("Document name is invalid")
    signer = get_signer(signer_id, db_path)
    if signer is None:
        raise LookupError("Signer is not registered")
    key = load_private_key(signer_id, passphrase, keys_dir)
    if public_key_fingerprint(key.public_key()) != signer["fingerprint"]:
        raise ValueError("Local private key does not match the registered public key")
    digest = sha256_hex(pdf_bytes)
    record = new_record(signer_id, signer["signer_name"], document_name, digest,
                        algorithm_for_key(key), signer["fingerprint"])
    record["signature"] = to_b64(sign_payload(key, canonical_payload(record)))
    log_event("SIGN", signer_id, document_name, digest, "SIGNED", db_path)
    return encode_record(record)
