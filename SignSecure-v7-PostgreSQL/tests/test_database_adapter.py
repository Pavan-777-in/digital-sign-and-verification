"""Offline adapter tests; PostgreSQL integration is separately exercised in CI."""
import ssl
import unittest
from src.database.database import connection_parameters,Result
from unittest.mock import Mock
class AdapterTests(unittest.TestCase):
    def test_remote_tls_and_decoded_credentials(self):
        cfg,schema=connection_parameters("postgresql://signsecure_app.ref:a%40b%3Ac@aws-0-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=verify-full")
        self.assertEqual(cfg["password"],"a@b:c")
        self.assertEqual(schema,"signsecure_private")
        self.assertIsInstance(cfg["ssl_context"],ssl.SSLContext)
        self.assertTrue(cfg["ssl_context"].check_hostname)
        self.assertEqual(cfg["ssl_context"].verify_mode,ssl.CERT_REQUIRED)
    def test_insecure_remote_and_schema_injection(self):
        for suffix in ("sslmode=disable","schema=public","schema=evil%3Bdrop"):
            with self.assertRaises(ValueError):connection_parameters("postgresql://u:p@example.com/postgres?"+suffix)
    def test_local_ci(self):
        cfg,_=connection_parameters("postgresql://u:p@localhost/db?sslmode=disable")
        self.assertIs(cfg["ssl_context"],False)
    def test_cursor_rows(self):
        cursor=Mock();cursor.description=[("value",),("flag",)]
        cursor.fetchone.return_value=(5,True)
        self.assertEqual(Result(cursor).fetchone(),{"value":5,"flag":True})

    def test_default_ca_bundle_and_inline_ca_cannot_disable_verification(self):
        import certifi
        import os
        from unittest.mock import patch
        dsn = "postgresql://u:p@example.com/postgres"
        with patch.dict(os.environ, {"SDS_SSL_ROOT_CERT_PEM": ""}):
            cfg, _ = connection_parameters(dsn)
            self.assertEqual(cfg["ssl_context"].verify_mode, ssl.CERT_REQUIRED)
        with open(certifi.where(), encoding="ascii") as file:
            ca_pem = file.read()
        with patch.dict(os.environ, {"SDS_SSL_ROOT_CERT_PEM": ca_pem}):
            cfg, _ = connection_parameters(dsn)
            self.assertEqual(cfg["ssl_context"].verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(cfg["ssl_context"].check_hostname)
            with self.assertRaises(ValueError):
                connection_parameters(dsn + "?sslrootcert=other.pem")
