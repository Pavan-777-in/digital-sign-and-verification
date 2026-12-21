import pytest
from src.core.key_management import generate_key_pair, load_private_key, public_key_fingerprint

def test_encrypted_key_and_no_overwrite(tmp_path):
    public, path = generate_key_pair("alice", "a secure passphrase", keys_dir=tmp_path)
    assert b"ENCRYPTED PRIVATE KEY" in path.read_bytes()
    assert public_key_fingerprint(public) == public_key_fingerprint(load_private_key("alice", "a secure passphrase", tmp_path).public_key())
    with pytest.raises(FileExistsError):
        generate_key_pair("alice", "a secure passphrase", keys_dir=tmp_path)
    with pytest.raises(ValueError):
        load_private_key("alice", "wrong passphrase", tmp_path)

def test_bad_id_rejected(tmp_path):
    with pytest.raises(ValueError):
        generate_key_pair("../escape", "a secure passphrase", keys_dir=tmp_path)
