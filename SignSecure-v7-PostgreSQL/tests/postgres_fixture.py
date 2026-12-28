"""Each test uses an isolated random schema in a dedicated test database."""
import os
import uuid
import contextlib
import unittest
from urllib.parse import urlsplit,urlunsplit,parse_qsl,urlencode
from src.database.database import connect

@contextlib.contextmanager
def postgres_test_schema():
    dsn=os.environ.get("SDS_TEST_DATABASE_URL")
    if not dsn: raise unittest.SkipTest("Set SDS_TEST_DATABASE_URL to a dedicated test PostgreSQL database.")
    schema="ss_test_"+uuid.uuid4().hex
    u=urlsplit(dsn);q=dict(parse_qsl(u.query));q["schema"]=schema
    test_dsn=urlunsplit((u.scheme,u.netloc,u.path,urlencode(q),u.fragment))
    try: yield test_dsn
    finally:
        with connect(test_dsn) as c: c.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
