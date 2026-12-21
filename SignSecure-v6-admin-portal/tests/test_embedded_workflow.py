"""Tests executable with unittest even without pytest."""
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import importlib.util
import sqlite3
import unittest
from pypdf import PdfReader, PdfWriter
from cryptography.hazmat.primitives import serialization
from src.core.key_management import generate_key_pair, load_private_key, public_key_fingerprint
from src.core.pdf_certificate import issue_certificate
from src.core.embedded_pdf import prepare_signature_page
from src.core.signed_pdf_workflow import sign_pdf_document, verify_pdf_document
from src.core.hashing import sha256_hex
from src.database.database import initialize
from src.database.signature_record_store import register_signer
from src.database.signed_document_store import new_code, normalize_code, save_signed_document, get_signed_document
from src.database.audit_manager import get_events, check_chain

HAS_PYHANKO = importlib.util.find_spec("pyhanko") is not None
PASSWORD = "local test passphrase"

def make_signature():
    from PIL import Image, ImageDraw
    image = Image.new('RGBA', (200, 60), (255,255,255,0))
    ImageDraw.Draw(image).line([(5,45),(40,10),(65,45),(100,12),(180,35)], fill='navy', width=3)
    out = BytesIO()
    image.save(out, format='PNG')
    return out.getvalue()


def make_pdf():
    writer = PdfWriter()
    writer.add_blank_page(595, 842)
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


class EmbeddedWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = TemporaryDirectory()
        cls.db = Path(cls.temp.name) / "test.db"
        cls.keys = Path(cls.temp.name) / "keys"
        initialize(cls.db)
        key, _ = generate_key_pair("company", PASSWORD, "RSA-PSS-SHA256", cls.keys)
        register_signer("company", "Example Company", key, cls.db)
        cls.pdf = make_pdf()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_random_codes_and_validation(self):
        values = {new_code() for _ in range(100)}
        self.assertEqual(len(values), 100)
        self.assertTrue(all(len(c) == 12 and normalize_code(c.lower()) == c for c in values))
        for invalid in ("", "ABC", "ABCDEFGHIJK!", "A"*13):
            with self.assertRaises(ValueError):
                normalize_code(invalid)

    def test_certificate_matches_registered_key(self):
        private = load_private_key("company", PASSWORD, self.keys)
        certificate = issue_certificate(private, "Example Company")
        self.assertEqual(public_key_fingerprint(private.public_key()),
                         public_key_fingerprint(certificate.public_key()))
        self.assertEqual(certificate.subject, certificate.issuer)

    def test_signature_page_preserved_original_page_count(self):
        prepared = PdfReader(BytesIO(prepare_signature_page(self.pdf, make_signature(), "123456789ABC")))
        self.assertEqual(len(prepared.pages), 1)
        self.assertEqual(prepared.pages[0].mediabox.width, 595)

    def test_wrong_code_and_wrong_document_fail(self):
        code = new_code()
        key = load_private_key("company", PASSWORD, self.keys)
        cert = issue_certificate(key, "Example Company")
        cert_der = cert.public_bytes(serialization.Encoding.DER)
        save_signed_document(code, "company", "offer.pdf", sha256_hex(self.pdf),
                             sha256_hex(b"mock signed bytes"), cert_der, self.db)
        self.assertEqual(get_signed_document(code, self.db)["signer_name"], "Example Company")
        with self.assertRaises(sqlite3.IntegrityError):
            save_signed_document(code, "company", "offer.pdf", "a", "b", cert_der, self.db)
        self.assertEqual(verify_pdf_document(self.pdf, code, self.db)["status"], "TAMPERED/INVALID")
        self.assertEqual(verify_pdf_document(self.pdf, "000000000000", self.db)["status"], "TAMPERED/INVALID")
        self.assertTrue(check_chain(self.db))

    def test_wrong_passphrase_prevents_signing(self):
        with self.assertRaises(ValueError):
            sign_pdf_document(self.pdf, "offer.pdf", "company", "incorrect password", self.db, self.keys)

    @unittest.skipUnless(HAS_PYHANKO, "pyHanko is required for actual PDF signing")
    def test_real_pdf_signature_and_tampering(self):
        result = sign_pdf_document(self.pdf, "offer.pdf", "company", PASSWORD, self.db, self.keys, signature_image=make_signature())
        signed = result["pdf"]
        code = result["code"]
        self.assertEqual(len(code), 12)
        self.assertNotEqual(signed, self.pdf)
        reader = PdfReader(BytesIO(signed))
        self.assertEqual(len(reader.pages), 1)
        fields = reader.get_fields()
        field = fields["SignSecure_" + code]
        self.assertEqual(field["/FT"], "/Sig")
        self.assertIsNotNone(field.get("/V"))
        self.assertEqual(verify_pdf_document(signed, code, self.db)["status"], "VALID")
        self.assertEqual(verify_pdf_document(signed + b"\n", code, self.db)["status"], "TAMPERED/INVALID")
        self.assertEqual(verify_pdf_document(self.pdf, code, self.db)["status"], "TAMPERED/INVALID")
        self.assertEqual(verify_pdf_document(signed, "000000000000", self.db)["status"], "TAMPERED/INVALID")
        self.assertTrue(check_chain(self.db))


if __name__ == "__main__":
    unittest.main()
