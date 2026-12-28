"""Passphrase-encrypted local private keys and public-key fingerprints."""
import hashlib
import os
import re
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from src.config import KEYS_DIR

_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


def validate_signer_id(signer_id: str) -> str:
    if not isinstance(signer_id, str) or not _ID_PATTERN.fullmatch(signer_id):
        raise ValueError("Signer ID must contain 1–64 letters, digits, _ or -")
    return signer_id


def public_key_pem(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_key_fingerprint(public_key) -> str:
    raw = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(raw).hexdigest()


def generate_encrypted_rsa_key(passphrase):
    if not isinstance(passphrase,str) or len(passphrase)<12:
        raise ValueError("Private key passphrase must contain at least 12 characters")
    private=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    encoded=private.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                  serialization.BestAvailableEncryption(passphrase.encode("utf-8")))
    return private.public_key(),encoded


def generate_key_pair(signer_id: str, passphrase: str, algorithm="Ed25519", keys_dir: Path | None = None):
    signer_id = validate_signer_id(signer_id)
    if not isinstance(passphrase, str) or len(passphrase) < 12:
        raise ValueError("Private key passphrase must contain at least 12 characters")
    if algorithm not in ("Ed25519", "RSA-PSS-SHA256"):
        raise ValueError("Unsupported signing algorithm")
    destination = Path(keys_dir) if keys_dir is not None else KEYS_DIR
    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    private_path = destination / f"{signer_id}.pem"
    if private_path.exists():
        raise FileExistsError("Signer already has a private key; refusing to overwrite")
    private_key = ed25519.Ed25519PrivateKey.generate() if algorithm == "Ed25519" else rsa.generate_private_key(public_exponent=65537, key_size=3072)
    raw = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    )
    fd = os.open(str(private_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(raw)
    try:
        private_path.chmod(0o600)
    except OSError:
        pass
    return private_key.public_key(), private_path


def load_private_key(signer_id: str, passphrase: str, keys_dir: Path | None = None):
    signer_id = validate_signer_id(signer_id)
    destination = Path(keys_dir) if keys_dir is not None else KEYS_DIR
    path = destination / f"{signer_id}.pem"
    if not path.is_file():
        raise FileNotFoundError("No local private key exists for this signer")
    try:
        return serialization.load_pem_private_key(path.read_bytes(), passphrase.encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise ValueError("Incorrect passphrase or invalid private key") from exc


def load_public_key(pem: bytes):
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError) as exc:
        raise ValueError("Invalid public key") from exc
    if not isinstance(key, (ed25519.Ed25519PublicKey, rsa.RSAPublicKey)):
        raise ValueError("Unsupported public key type")
    return key
