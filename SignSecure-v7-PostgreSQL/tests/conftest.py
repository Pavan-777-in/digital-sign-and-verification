import pytest
from src.database.database import initialize
from src.core.key_management import generate_key_pair
from src.database.signature_record_store import register_signer
from tests.postgres_fixture import postgres_test_schema

@pytest.fixture
def env(tmp_path):
    import unittest
    try:
        with postgres_test_schema() as db:
            keys_dir=tmp_path/"keys"
            initialize(db)
            public,_=generate_key_pair("acme","correct horse battery staple",keys_dir=keys_dir)
            register_signer("acme","ACME Corp",public,db)
            yield db,keys_dir
    except unittest.SkipTest as exc:
        pytest.skip(str(exc))
