"""Versioned detached signature record: all metadata except signature is signed."""
import json
import re
from datetime import datetime, timezone
from src.config import MAX_RECORD_BYTES
from src.utils.encoding import from_b64

REQUIRED = {"version", "signer_id", "signer_name", "document_name", "timestamp", "document_sha256", "algorithm", "public_key_fingerprint", "signature"}
_HASH = re.compile(r"^[0-9a-f]{64}$")


def canonical_payload(record: dict) -> bytes:
    # Do not silently strip additional fields: any extra fields must be signed too.
    metadata = {key: value for key, value in record.items() if key != "signature"}
    return json.dumps(metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def new_record(signer_id, signer_name, document_name, digest, algorithm, fingerprint):
    return {"version": 1, "signer_id": signer_id, "signer_name": signer_name,
            "document_name": document_name, "timestamp": datetime.now(timezone.utc).isoformat(),
            "document_sha256": digest, "algorithm": algorithm, "public_key_fingerprint": fingerprint}


def encode_record(record: dict) -> bytes:
    return json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")


def parse_record(content: bytes) -> dict:
    if not isinstance(content, bytes) or len(content) > MAX_RECORD_BYTES:
        raise ValueError("Signature JSON is missing or too large")
    try:
        record = json.loads(content.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Signature record is not valid JSON") from exc
    if not isinstance(record, dict) or set(record) != REQUIRED:
        raise ValueError("Signature record has missing or unexpected fields")
    if record["version"] != 1 or type(record["version"]) is not int:
        raise ValueError("Unsupported signature record version")
    for field in ("signer_id", "signer_name", "document_name", "timestamp"):
        if not isinstance(record[field], str) or not (1 <= len(record[field]) <= 255):
            raise ValueError(f"Invalid field: {field}")
    if record["algorithm"] not in ("Ed25519", "RSA-PSS-SHA256"):
        raise ValueError("Unsupported signature algorithm")
    if not isinstance(record["document_sha256"], str) or not _HASH.fullmatch(record["document_sha256"]):
        raise ValueError("Invalid SHA-256 document hash")
    if not isinstance(record["public_key_fingerprint"], str) or not _HASH.fullmatch(record["public_key_fingerprint"]):
        raise ValueError("Invalid public key fingerprint")
    try:
        datetime.fromisoformat(record["timestamp"])
    except ValueError as exc:
        raise ValueError("Invalid timestamp") from exc
    from_b64(record["signature"])
    return record
