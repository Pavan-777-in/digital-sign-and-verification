"""Public-key registration, never private key storage."""
from src.database.database import connect
from src.core.key_management import public_key_pem, public_key_fingerprint, load_public_key, validate_signer_id
from src.core.digital_signature import algorithm_for_key


def register_signer(signer_id: str, signer_name: str, public_key, db_path=None):
    validate_signer_id(signer_id)
    if not signer_name or len(signer_name) > 255:
        raise ValueError("Signer name is required (max 255 characters)")
    pem = public_key_pem(public_key).decode("ascii")
    fingerprint = public_key_fingerprint(public_key)
    with connect(db_path) as conn:
        # Explicitly reject replacement of trusted keys.
        conn.execute("INSERT INTO signers (signer_id, signer_name, algorithm, public_key_pem, fingerprint) VALUES (?,?,?,?,?)",
                     (signer_id, signer_name, algorithm_for_key(public_key), pem, fingerprint))
    return fingerprint


def get_signer(signer_id: str, db_path=None):
    validate_signer_id(signer_id)
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM signers WHERE signer_id=?", (signer_id,)).fetchone()
    return dict(row) if row else None


def list_signers(db_path=None):
    with connect(db_path) as conn:
        return [dict(row) for row in conn.execute("SELECT signer_id, signer_name, algorithm, fingerprint, registered_at FROM signers ORDER BY signer_id")]


def signer_public_key(signer_id: str, db_path=None):
    row = get_signer(signer_id, db_path)
    if row is None:
        raise LookupError("Unknown signer: register/trust the public key before verifying")
    return load_public_key(row["public_key_pem"].encode("ascii"))
