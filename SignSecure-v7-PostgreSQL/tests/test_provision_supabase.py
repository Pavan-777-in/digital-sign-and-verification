"""Offline tests for safely completing the Supabase connection URI."""
import unittest
from urllib.parse import urlsplit,unquote
from provision_supabase import complete_owner_uri

class ProvisionTests(unittest.TestCase):
    def test_password_encoding(self):
        uri=complete_owner_uri(
            "postgresql://postgres.example:[YOUR-DATABASE-PASSWORD]@host:5432/postgres",
            "a@b:c%/?#[]")
        self.assertEqual(unquote(urlsplit(uri).password), "a@b:c%/?#[]")
        self.assertEqual(urlsplit(uri).hostname, "host")

    def test_invalid_template_or_empty_password(self):
        for template,password in (("postgresql://u:p@host/db","a"),
                                  ("postgresql://u:[YOUR-PASSWORD]@host/db","")):
            with self.assertRaises(ValueError):
                complete_owner_uri(template,password)
