from src.core.hashing import sha256_hex

def test_sha256_known_vector():
    assert sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

def test_change_changes_hash():
    assert sha256_hex(b"a") != sha256_hex(b"b")
