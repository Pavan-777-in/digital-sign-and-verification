"""Append-only-in-app, hash-linked local audit events (not tamperproof)."""
import hashlib
import json
from datetime import datetime, timezone
from src.database.database import connect

GENESIS = "0" * 64


def _digest(previous, details):
    packed = json.dumps(details, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256((previous + packed).encode("utf-8")).hexdigest()


def log_event(action, signer, document_name, document_hash, status=None, db_path=None):
    if action not in ("SIGN", "VERIFY"):
        raise ValueError("Unsupported audit action")
    now = datetime.now(timezone.utc).isoformat()
    with connect(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        tail = conn.execute("SELECT entry_hash FROM audit_history ORDER BY id DESC LIMIT 1").fetchone()
        previous = tail["entry_hash"] if tail else GENESIS
        details = {"signer": signer, "document_name": document_name, "document_hash": document_hash,
                   "action": action, "verification_status": status, "timestamp": now}
        entry_hash = _digest(previous, details)
        conn.execute("""INSERT INTO audit_history (signer, document_name, document_hash, action,
                        verification_status, timestamp, previous_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?)""",
                     (signer, document_name, document_hash, action, status, now, previous, entry_hash))
    return entry_hash


def get_events(db_path=None, limit=200):
    with connect(db_path) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM audit_history ORDER BY id DESC LIMIT ?", (limit,))]


def check_chain(db_path=None):
    with connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM audit_history ORDER BY id ASC").fetchall()
    previous = GENESIS
    for row in rows:
        details = {key: row[key] for key in ("signer", "document_name", "document_hash", "action", "verification_status", "timestamp")}
        if row["previous_hash"] != previous or row["entry_hash"] != _digest(previous, details):
            return False
        previous = row["entry_hash"]
    return True
