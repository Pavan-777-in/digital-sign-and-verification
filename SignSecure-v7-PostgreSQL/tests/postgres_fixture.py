"""Integration tests are isolated in a fresh PostgreSQL schema; never use the app DSN."""
import os
import uuid
import contextlib
import unittest

@contextlib.contextmanager
def postgres_test_schema():
    dsn=os.environ.get("SDS_TEST_DATABASE_URL")
    if not dsn:
        raise unittest.SkipTest("Set SDS_TEST_DATABASE_URL to a dedicated test PostgreSQL database.")
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo
    schema="ss_test_"+uuid.uuid4().hex
    with psycopg.connect(dsn,autocommit=True) as c:
        c.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    try:
        yield make_conninfo(dsn,options="-c search_path="+schema)
    finally:
        with psycopg.connect(dsn,autocommit=True) as c:
            c.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
