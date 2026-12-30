"""Offline tests for the first-install activation file; no hosted changes."""
import base64
import hashlib
import os
from unittest.mock import patch

import pytest
from dotenv import dotenv_values
from io import StringIO

import prepare_cloud_setup as cloud
from src.security.crypto import check_password, integrity_mac
from src.config import KEYS_DIR
from src.database.database import connection_parameters


def test_scram_verifier_structure_and_known_derivation():
    result = cloud.scram_verifier("long-test-password", salt=b"0123456789abcdef")
    algorithm, params, keys = result.split("$")
    iteration, salt = params.split(":")
    stored, server = map(base64.b64decode, keys.split(":"))
    assert algorithm == "SCRAM-SHA-256"
    assert iteration == "4096"
    assert base64.b64decode(salt) == b"0123456789abcdef"
    assert len(stored) == len(server) == hashlib.sha256().digest_size
    assert result == cloud.scram_verifier("long-test-password", salt=b"0123456789abcdef")
    assert result != cloud.scram_verifier("other-test-password", salt=b"0123456789abcdef")


def test_bundle_is_private_guarded_and_matches_runtime():
    runtime = "r" * 42
    master = "a" * 64
    admin_pass = "private-test-password-123"
    env, sql = cloud.make_bundle(
        "admin", "O'Connor", "admin@example.test", admin_pass,
        runtime_password=runtime, master=master,
    )
    values = dotenv_values(stream=StringIO(env))
    cfg, schema = connection_parameters(values["SDS_DATABASE_URL"])
    assert cfg["user"] == "signsecure_app." + cloud.PROJECT_REF
    assert cfg["password"] == runtime
    assert schema == "signsecure_private"
    assert values["SDS_MASTER_KEY"] == master
    for private in (runtime, master, admin_pass):
        assert private not in sql
    assert admin_pass not in env
    assert "O''Connor" in sql
    assert "BEGIN;" in sql and sql.rstrip().endswith("COMMIT;")
    assert sql.count("ALTER ROLE signsecure_app LOGIN PASSWORD") == 1
    assert "rolcanlogin" in sql
    for table in cloud.PRIVATE_TABLES:
        assert "EXISTS (SELECT 1 FROM signsecure_private." + table + ")" in sql
    assert "'super_admin', 'approved', 0" in sql
    phc = sql.split("'$argon2id$", 1)[1].split("'", 1)[0]
    assert check_password(admin_pass, "$argon2id$" + phc)
    with patch.dict(os.environ, {"SDS_MASTER_KEY": master}):
        assert integrity_mac(KEYS_DIR, "master-key-check", b"SignSecure registry v8") in sql


def test_file_creation_does_not_overwrite(tmp_path):
    p = tmp_path / ".env"
    cloud.write_private(p, "private test data")
    with pytest.raises(FileExistsError):
        cloud.write_private(p, "replacement")
    assert p.read_text() == "private test data"
