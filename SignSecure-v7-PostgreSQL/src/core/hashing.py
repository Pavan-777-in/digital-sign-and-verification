"""SHA-256 fingerprint of exact PDF bytes."""
import hashlib


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
