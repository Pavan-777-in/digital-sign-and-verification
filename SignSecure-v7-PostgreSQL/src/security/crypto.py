"""Argon2id passwords, authenticated encryption for local secrets."""
import hashlib
import hmac
import os
from pathlib import Path
from src.config import KEYS_DIR
from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def password_bytes(password, *, new=False):
    if not isinstance(password, str):
        raise ValueError("Invalid password.")
    data = password.encode("utf-8")
    if not 1 <= len(data) <= 256 or (new and len(password) < 12):
        raise ValueError("Use a password/passphrase of at least 12 characters and at most 256 UTF-8 bytes.")
    return data


def hash_password(password):
    return Argon2id(salt=os.urandom(16), length=32, iterations=3, lanes=1,
                    memory_cost=32 * 1024).derive_phc_encoded(password_bytes(password, new=True))


def check_password(password, stored):
    try:
        Argon2id.verify_phc_encoded(password_bytes(password), stored)
        return True
    except (ValueError, TypeError, InvalidKey):
        return False


def digest_secret(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def master_key(keys_dir):
    """Create once using exclusive OS creation. Do not silently regenerate a damaged key."""
    if Path(keys_dir).resolve() == KEYS_DIR.resolve():
        supplied=os.environ.get("SDS_MASTER_KEY")
        if supplied:
            try: key=bytes.fromhex(supplied)
            except ValueError as exc: raise RuntimeError("Invalid SDS_MASTER_KEY.") from exc
            if len(key)!=32: raise RuntimeError("SDS_MASTER_KEY must be a 64-character hexadecimal secret.")
            return key
        raise RuntimeError("Set the persistent SDS_MASTER_KEY secret in the server environment.")
    directory = Path(keys_dir)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory / "v5-master.key"
    if not path.exists():
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as f:
                f.write(os.urandom(32))
                f.flush()
                os.fsync(f.fileno())
    key = path.read_bytes()
    if len(key) != 32:
        raise RuntimeError("Local security master key is unreadable. Restore it from backup.")
    return key


def seal(keys_dir, value, aad):
    nonce = os.urandom(12)
    return nonce + AESGCM(master_key(keys_dir)).encrypt(nonce, value, aad.encode("utf-8"))


def unseal(keys_dir, value, aad):
    return AESGCM(master_key(keys_dir)).decrypt(value[:12], value[12:], aad.encode("utf-8"))


def integrity_mac(keys_dir, domain, message):
    """Domain-separated HMAC; the master key also serves as the AES-GCM root."""
    key = hmac.digest(master_key(keys_dir), ("signsecure/mac/" + domain).encode("utf-8"), "sha256")
    return hmac.digest(key, message, "sha256").hex()


def account_mac(keys_dir, row):
    import json
    fields = ("id","username","display_name","email","password_hash","role","status","must_change","created_at")
    message = json.dumps([row[k] for k in fields], ensure_ascii=False, separators=(",",":")).encode()
    return integrity_mac(keys_dir, "v6-account", message)
