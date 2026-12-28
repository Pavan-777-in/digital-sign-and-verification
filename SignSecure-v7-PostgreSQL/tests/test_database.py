from src.database.audit_manager import log_event, get_events, check_chain
from src.database.database import connect

def test_audit_records_and_chain(env):
    db, keys = env
    log_event("SIGN", "acme", "doc.pdf", "abc", "SIGNED", db)
    log_event("VERIFY", "acme", "doc.pdf", "abc", "VALID", db)
    assert len(get_events(db)) == 2
    assert check_chain(db)
    with connect(db) as conn:
        conn.execute("UPDATE audit_history SET document_name='altered.pdf' WHERE id=1")
    assert not check_chain(db)
