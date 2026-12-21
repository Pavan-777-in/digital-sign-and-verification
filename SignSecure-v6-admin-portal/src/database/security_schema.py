"""V6 account roles and migration from V5, retaining key and document ownership."""
from src.database.database import connect, initialize

from src.security.crypto import account_mac

def initialize_security(db_path, keys_dir):
    initialize(db_path)
    with connect(db_path) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS accounts (
            id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            display_name TEXT NOT NULL, password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL, email TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('signer','super_admin')),
            status TEXT NOT NULL CHECK(status IN ('pending','approved','rejected','suspended')),
            must_change INTEGER NOT NULL DEFAULT 0 CHECK(must_change IN (0,1)),
            account_mac TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES accounts(id),
            created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL, session_mac TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS session_user ON sessions(user_id);
        CREATE TABLE IF NOT EXISTS account_keys (
            signer_id TEXT PRIMARY KEY REFERENCES signers(signer_id),
            user_id TEXT NOT NULL REFERENCES accounts(id),
            revoked_at INTEGER, key_mac TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS key_owner ON account_keys(user_id);
        CREATE TABLE IF NOT EXISTS account_documents (
            verification_code TEXT PRIMARY KEY REFERENCES signed_documents(verification_code),
            user_id TEXT NOT NULL REFERENCES accounts(id),
            ciphertext BLOB, byte_count INTEGER NOT NULL,
            download_name TEXT NOT NULL, registry_mac TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS document_owner ON account_documents(user_id);
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY, user_id TEXT REFERENCES accounts(id),
            action TEXT NOT NULL, outcome TEXT NOT NULL, timestamp INTEGER NOT NULL,
            previous_mac TEXT NOT NULL, entry_mac TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS event_owner ON security_events(user_id, id);
        CREATE TABLE IF NOT EXISTS throttles (
            bucket TEXT PRIMARY KEY, window_start INTEGER NOT NULL, hits INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS security_policy (
            id INTEGER PRIMARY KEY CHECK(id=1), idle_seconds INTEGER NOT NULL,
            login_attempts INTEGER NOT NULL, policy_mac TEXT NOT NULL
        );
        """)
        c.execute("BEGIN IMMEDIATE")
        cols = {r["name"] for r in c.execute("PRAGMA table_info(accounts)")}
        if "role" not in cols:
            # SQLite 3.35+ supports removing obsolete columns. All V5 signers require approval.
            c.execute("PRAGMA secure_delete=ON")
            c.execute("DELETE FROM sessions")
            c.execute("DROP TABLE IF EXISTS recovery_codes")
            for col in ("totp_secret", "last_step", "active"):
                c.execute("ALTER TABLE accounts DROP COLUMN " + col)
            for declaration in ("email TEXT NOT NULL DEFAULT ''",
                                "role TEXT NOT NULL DEFAULT 'signer'",
                                "status TEXT NOT NULL DEFAULT 'pending'",
                                "must_change INTEGER NOT NULL DEFAULT 0",
                                "account_mac TEXT NOT NULL DEFAULT ''"):
                c.execute("ALTER TABLE accounts ADD COLUMN " + declaration)
            for row in c.execute("SELECT * FROM accounts").fetchall():
                c.execute("UPDATE accounts SET account_mac=? WHERE id=?", (account_mac(keys_dir,row),row["id"]))
        session_cols = {r["name"] for r in c.execute("PRAGMA table_info(sessions)")}
        if "session_mac" not in session_cols:
            c.execute("DELETE FROM sessions")
            c.execute("ALTER TABLE sessions ADD COLUMN session_mac TEXT NOT NULL DEFAULT ''")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_super_admin ON accounts(role) WHERE role='super_admin'")
