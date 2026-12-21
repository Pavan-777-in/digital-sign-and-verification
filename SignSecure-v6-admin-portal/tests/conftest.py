import pytest
from pypdf import PdfWriter
from io import BytesIO
from src.database.database import initialize
from src.core.key_management import generate_key_pair
from src.database.signature_record_store import register_signer

@pytest.fixture
def pdf_bytes():
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    stream = BytesIO()
    writer.write(stream)
    return stream.getvalue()

@pytest.fixture
def env(tmp_path):
    database = tmp_path / "audit.db"
    keys_dir = tmp_path / "keys"
    initialize(database)
    public, _ = generate_key_pair("acme", "correct horse battery staple", keys_dir=keys_dir)
    register_signer("acme", "ACME Corp", public, database)
    return database, keys_dir
