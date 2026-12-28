"""Verification orchestration tests using real certificates and mocked registry/CMS.
The separate PostgreSQL/pyHanko integration tests exercise the actual backends.
"""
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch,Mock
from contextlib import contextmanager
from cryptography.hazmat.primitives import serialization
from src.core.key_management import generate_key_pair,load_private_key,public_key_pem,public_key_fingerprint
from src.core.pdf_certificate import issue_certificate
from src.core.hashing import sha256_hex
from src.security.crypto import master_key,account_mac,hash_password
from src.security.service import SecurityService
from tests.test_embedded_workflow import make_pdf

class AutomaticVerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.root=Path(cls.temp.name)
        master_key(cls.root)
        public,_=generate_key_pair("test_key","test only password","RSA-PSS-SHA256",cls.root)
        private=load_private_key("test_key","test only password",cls.root)
        cls.fingerprint=public_key_fingerprint(public)
        cls.cert=issue_certificate(private,"Test Person").public_bytes(serialization.Encoding.DER)
        cls.pem=public_key_pem(public).decode()

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def setUp(self):
        self.s=SecurityService.__new__(SecurityService)
        self.s.db_url="mock database";self.s.keys_dir=self.root
        self.pdf=make_pdf()
        self.owner={"id":"owner","username":"owner","display_name":"Test Person","email":"owner@example.test",
                    "password_hash":hash_password("mock account password"),"role":"signer","status":"approved",
                    "must_change":0,"created_at":1234}
        self.owner["account_mac"]=account_mac(self.root,self.owner)
        self.record={"document_id":"1"*32,"signer_id":"test_key","document_name":"example.pdf",
                     "original_sha256":sha256_hex(b"original"),"signed_sha256":sha256_hex(self.pdf),
                     "cert_der":self.cert,"created_at":"2026-12-23T00:00:00+00:00",
                     "signer_name":"Test Person","fingerprint":self.fingerprint,"public_key_pem":self.pem}
        self.state={"revoked_at":None,"user_id":"owner","document_owner":"owner",
                    "key_mac":self.s._key_mac("owner","test_key",self.fingerprint,None),"status":"approved"}
        self.state["registry_mac"]=self.s._record_mac("owner",self.record["document_id"],"test_key",
             self.record["document_name"],self.record["original_sha256"],self.record["signed_sha256"],
             self.cert,self.record["created_at"],self.fingerprint)
        self.lookup=Mock(side_effect=lambda digest,dsn:dict(self.record) if digest==self.record["signed_sha256"] else None)
        self.cms=Mock(return_value=True)
        @contextmanager
        def fake_conn(*args):
            conn=Mock()
            def execute(query,params=None):
                row=self.owner if "FROM accounts WHERE" in query else self.state
                return Mock(fetchone=Mock(return_value=row))
            conn.execute.side_effect=execute
            yield conn
        for obj,name,value in [(self.s,"_limit",Mock()),(self.s,"_event",Mock()),
                                ("src.security.service","connect",fake_conn),
                                ("src.security.service","get_signed_document_by_digest",self.lookup),
                                ("src.security.service","validate_embedded_signature",self.cms),
                                ("src.security.service","log_event",Mock())]:
            patcher=patch.object(obj,name,value) if not isinstance(obj,str) else patch(obj+"."+name,value)
            patcher.start(); self.addCleanup(patcher.stop)

    def test_pdf_only_lookup_uses_sha256(self):
        answer=self.s.verify(self.pdf)
        self.assertEqual(answer["status"],"VALID")
        self.lookup.assert_called_once_with(sha256_hex(self.pdf),self.s.db_url)
        self.cms.assert_called_once_with(self.pdf,self.cert,self.record["document_id"])

    def test_changed_pdf_rejected_before_signature_parser(self):
        self.assertEqual(self.s.verify(self.pdf+b"changed")["status"],"INVALID")
        self.cms.assert_not_called()

    def test_invalid_cms_rejected(self):
        self.cms.return_value=False
        self.assertEqual(self.s.verify(self.pdf)["status"],"INVALID")

    def test_registry_metadata_tampering_rejected(self):
        self.record["document_name"]="changed.pdf"
        self.assertEqual(self.s.verify(self.pdf)["status"],"INVALID")

    def test_revoked_key_rejected(self):
        self.state["revoked_at"]=999
        self.state["key_mac"]=self.s._key_mac("owner","test_key",self.fingerprint,999)
        self.assertEqual(self.s.verify(self.pdf)["status"],"REVOKED")

    def test_suspended_owner_rejected(self):
        self.owner["status"]="suspended"
        self.owner["account_mac"]=account_mac(self.root,self.owner)
        self.assertEqual(self.s.verify(self.pdf)["status"],"REVOKED")

if __name__=="__main__":unittest.main()
