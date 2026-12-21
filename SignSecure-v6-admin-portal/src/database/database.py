"""SQLite tables and context-managed connections."""
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from src.config import DB_PATH


class ClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


def connect(db_path: Path | None = None):
    path = Path(db_path) if db_path is not None else DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), timeout=10, factory=ClosingConnection)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def initialize(db_path: Path | None = None):
    with connect(db_path) as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS signers (
                signer_id TEXT PRIMARY KEY,
                signer_name TEXT NOT NULL,
                algorithm TEXT NOT NULL,
                public_key_pem TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                registered_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            CREATE TABLE IF NOT EXISTS signed_documents (
                verification_code TEXT PRIMARY KEY CHECK(length(verification_code) = 12),
                signer_id TEXT NOT NULL REFERENCES signers(signer_id),
                document_name TEXT NOT NULL,
                original_sha256 TEXT NOT NULL,
                signed_sha256 TEXT NOT NULL,
                cert_der BLOB NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                signer TEXT,
                document_name TEXT,
                document_hash TEXT,
                action TEXT NOT NULL CHECK(action IN ('SIGN','VERIFY')),
                verification_status TEXT,
                timestamp TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );
        """)
