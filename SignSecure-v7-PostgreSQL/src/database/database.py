"""Pure-Python PostgreSQL adapter with verified TLS and private schema isolation."""
from contextlib import contextmanager
import re
import ssl
import certifi
from urllib.parse import urlsplit, parse_qs, unquote
from src.config import DATABASE_URL, PROJECT_ROOT
import os

DEFAULT_SCHEMA = "signsecure_private"

def database_url(value=None):
    dsn = value or DATABASE_URL
    if not isinstance(dsn,str) or not dsn.strip():
        raise RuntimeError("Configure SDS_DATABASE_URL in your server environment.")
    return dsn

def connection_parameters(dsn):
    url=urlsplit(database_url(dsn))
    if url.scheme not in ("postgres","postgresql") or not url.hostname or not url.username or not url.password:
        raise ValueError("Use a PostgreSQL connection URI with username and password.")
    query=parse_qs(url.query,strict_parsing=True)
    if set(query)-{"sslmode","sslrootcert","schema"} or any(len(v)!=1 for v in query.values()):
        raise ValueError("Unsupported connection URI options.")
    schema=query.get("schema",[DEFAULT_SCHEMA])[0]
    if not re.fullmatch(r"signsecure_private|ss_test_[0-9a-f]{32}",schema):
        raise ValueError("Invalid private database schema.")
    local=url.hostname in ("localhost","127.0.0.1","::1")
    mode=query.get("sslmode",["disable" if local else "verify-full"])[0]
    if mode=="disable" and local:
        tls=False
    elif mode in ("verify-full","require"):
        # Even 'require' is upgraded to authenticated TLS; never trust arbitrary certificates.
        cafile=query.get("sslrootcert",[os.environ.get("SDS_SSL_ROOT_CERT")])[0]
        pem=os.environ.get("SDS_SSL_ROOT_CERT_PEM")
        if cafile and pem:
            raise ValueError("Configure either a CA file or inline CA PEM, not both.")
        # Use a maintained public CA bundle, independent of Windows TLS interception.
        # An explicit official CA overrides the public bundle; hostname verification remains on.
        if pem:
            tls=ssl.create_default_context(cadata=pem)
        else:
            tls=ssl.create_default_context(cafile=cafile or certifi.where())
        tls.minimum_version=ssl.TLSVersion.TLSv1_2
    else:
        raise ValueError("Remote connections require verified TLS.")
    return dict(user=unquote(url.username),password=unquote(url.password),host=url.hostname,
                port=url.port or 5432,database=unquote(url.path.lstrip("/") or "postgres"),
                ssl_context=tls,timeout=30,application_name="SignSecure"),schema

class Result:
    def __init__(self,cursor): self.cursor=cursor
    @property
    def rowcount(self): return self.cursor.rowcount
    def _row(self,row):
        if row is None:return None
        return {str(desc[0].decode() if isinstance(desc[0],bytes) else desc[0]): value
                for desc,value in zip(self.cursor.description,row)}
    def fetchone(self): return self._row(self.cursor.fetchone())
    def fetchall(self): return [self._row(row) for row in self.cursor.fetchall()]
    def __iter__(self):
        for row in self.cursor: yield self._row(row)

class Connection:
    def __init__(self,raw): self.raw=raw; self.cursors=[]
    def execute(self,statement,params=()):
        cursor=self.raw.cursor()
        self.cursors.append(cursor)
        cursor.execute(statement,params)
        return Result(cursor)
    def close(self):
        for cursor in self.cursors:
            try: cursor.close()
            except Exception: pass
        self.raw.close()

@contextmanager
def connect(db_url=None):
    import pg8000.dbapi
    params,schema=connection_parameters(db_url)
    raw=pg8000.dbapi.connect(**params)
    conn=Connection(raw)
    try:
        conn.execute("SET LOCAL lock_timeout = '20s'")
        conn.execute("SET LOCAL statement_timeout = '60s'")
        conn.execute(f'SET LOCAL search_path TO "{schema}", pg_catalog')
        conn.execute("SELECT pg_advisory_xact_lock(734085271)")
        yield conn
        raw.commit()
    except BaseException:
        try: raw.rollback()
        except Exception: pass
        raise
    finally:
        conn.close()

def prepare_schema(conn,db_url=None):
    _,schema=connection_parameters(db_url)
    if conn.execute("SELECT to_regnamespace(%s) AS schema_exists",(schema,)).fetchone()["schema_exists"] is None:
        conn.execute(f'CREATE SCHEMA "{schema}"')
    conn.execute(f'REVOKE ALL ON SCHEMA "{schema}" FROM PUBLIC')
    # Supabase API roles never receive access to the private registry.
    for role in ("anon","authenticated","service_role"):
        if conn.execute("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=%s) AS present",(role,)).fetchone()["present"]:
            conn.execute(f'REVOKE ALL ON SCHEMA "{schema}" FROM "{role}"')

SCHEMA = """
CREATE TABLE IF NOT EXISTS signers (
    signer_id TEXT PRIMARY KEY,
    signer_name TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    public_key_pem TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    registered_at TEXT NOT NULL DEFAULT (to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
);
CREATE TABLE IF NOT EXISTS signed_documents (
    document_id TEXT PRIMARY KEY CHECK(length(document_id) IN (12,32)),
    signer_id TEXT NOT NULL REFERENCES signers(signer_id),
    document_name TEXT NOT NULL,
    original_sha256 TEXT NOT NULL,
    signed_sha256 TEXT NOT NULL,
    cert_der BYTEA NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS signed_pdf_digest ON signed_documents(signed_sha256);
CREATE TABLE IF NOT EXISTS audit_history (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    signer TEXT,
    document_name TEXT,
    document_hash TEXT,
    action TEXT NOT NULL CHECK(action IN ('SIGN','VERIFY')),
    verification_status TEXT,
    timestamp TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"""

def apply_schema(conn, schema):
    for statement in schema.split(";"):
        if statement.strip():
            conn.execute(statement)

def protect_tables(conn, names):
    for name in names:
        conn.execute(f'ALTER TABLE "{name}" ENABLE ROW LEVEL SECURITY')
        conn.execute(f'REVOKE ALL ON TABLE "{name}" FROM PUBLIC')
        for role in ("anon","authenticated","service_role"):
            if conn.execute("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=%s) AS present",(role,)).fetchone()["present"]:
                conn.execute(f'REVOKE ALL ON TABLE "{name}" FROM "{role}"')

def initialize(db_url=None):
    with connect(db_url) as conn:
        prepare_schema(conn,db_url)
        apply_schema(conn,SCHEMA)
        protect_tables(conn,("signers","signed_documents","audit_history"))
