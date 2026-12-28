"""Offline cryptographic primitives / PDF geometry; real CMS when pyHanko installed."""
import importlib.util
import unittest
import tempfile
from pathlib import Path
from io import BytesIO
from pypdf import PdfWriter,PdfReader
from cryptography.hazmat.primitives import serialization
from src.core.key_management import generate_key_pair,load_private_key,public_key_fingerprint
from src.core.pdf_certificate import issue_certificate
from src.core.embedded_pdf import signature_box,embed_pdf_signature,validate_embedded_signature
from src.core.hashing import sha256_hex
from src.database.signed_document_store import new_document_id,normalize_document_id

def make_pdf(rotation=0,width=595,height=842):
    writer=PdfWriter()
    page=writer.add_blank_page(width,height)
    if rotation: page.rotate(rotation)
    out=BytesIO();writer.write(out);return out.getvalue()

class OfflineTests(unittest.TestCase):
    def test_ids_are_internal_random_uuid(self):
        values={new_document_id() for _ in range(100)}
        self.assertEqual(len(values),100)
        for v in values: self.assertEqual(normalize_document_id(v),v)
        for v in ("", "wrong", "../keys", "A"*32):
            with self.assertRaises(ValueError): normalize_document_id(v)

    def test_pdf_signature_widget_geometry(self):
        self.assertEqual(signature_box(make_pdf()),(338,12,583,87))
        for rot in (0,90,180,270):
            for w,h in ((595,842),(842,100)):
                x1,y1,x2,y2=signature_box(make_pdf(rot,w,h))
                self.assertTrue(0<=x1<x2<=w and 0<=y1<y2<=h)

    def test_small_page_rejected(self):
        with self.assertRaises(ValueError):signature_box(make_pdf(width=100,height=70))

    def test_hash_changes_with_tampering(self):
        pdf=make_pdf()
        self.assertNotEqual(sha256_hex(pdf),sha256_hex(pdf+b"x"))

    def test_encrypted_rsa_key_and_certificate(self):
        with tempfile.TemporaryDirectory() as tmp:
            public,path=generate_key_pair("signer","secure key password","RSA-PSS-SHA256",Path(tmp))
            self.assertIn(b"ENCRYPTED PRIVATE KEY",path.read_bytes())
            with self.assertRaises(ValueError):load_private_key("signer","wrong password",Path(tmp))
            private=load_private_key("signer","secure key password",Path(tmp))
            cert=issue_certificate(private,"Test Signer")
            self.assertEqual(public_key_fingerprint(cert.public_key()),public_key_fingerprint(public))
            self.assertEqual(private.key_size,3072)

    @unittest.skipUnless(importlib.util.find_spec("pyhanko"),"pyHanko unavailable")
    def test_actual_cms_signing_and_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            generate_key_pair("signer","secure key password","RSA-PSS-SHA256",Path(tmp))
            private=load_private_key("signer","secure key password",Path(tmp))
            cert=issue_certificate(private,"Test Signer")
            der=cert.public_bytes(serialization.Encoding.DER)
            pdf=make_pdf();doc_id=new_document_id()
            signed=embed_pdf_signature(pdf,private,cert,doc_id)
            self.assertTrue(signed.startswith(pdf))  # incremental signing
            self.assertTrue(validate_embedded_signature(signed,der,doc_id))
            reader=PdfReader(BytesIO(signed))
            self.assertEqual(len(reader.pages),1)
            self.assertEqual(len(reader.get_fields()),1)
            self.assertTrue(reader.pages[-1].get("/Annots"))
            with self.assertRaises(ValueError):signature_box(signed)
            tampered=bytearray(signed);tampered[20]^=1
            try: ok=validate_embedded_signature(bytes(tampered),der,doc_id)
            except Exception: ok=False
            self.assertFalse(ok)

if __name__=="__main__":unittest.main()
