"""Adversarial service-level tests. PyHanko end-to-end test is conditional."""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from src.security.service import SecurityService, AccessDenied, RateLimited, IDLE_SECONDS
from src.database.database import connect
from tests.test_embedded_workflow import make_pdf
from tests.postgres_fixture import postgres_test_schema

PASSWORD = "strong account passphrase"
ADMIN_PASSWORD = "unique admin passphrase"
KEY_PASSWORD = "different signing passphrase"

class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.schema=postgres_test_schema()
        self.db=self.schema.__enter__()
        self.addCleanup(self.schema.__exit__,None,None,None)
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.keys=self.root/"keys"
        self.clock=1_800_000_000
        self.patch=patch("src.security.service.now",side_effect=lambda:self.clock)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.s=SecurityService(self.db,self.keys)
        self.s.bootstrap_admin("superadmin","Super Admin","admin@example.test",ADMIN_PASSWORD)
        self.admin=self.s.login("superadmin",ADMIN_PASSWORD)


    def account(self,username):
        uid=self.s.register(username,username.title(),username+"@example.test",PASSWORD)
        self.s.admin_set_status(self.admin,uid,"approved",ADMIN_PASSWORD)
        return self.s.login(username,PASSWORD),uid,None

    def test_guest_cannot_access_private_service(self):
        for fn,args in [(self.s.documents,()),(self.s.keys,()),(self.s.activity,()),(self.s.download,("123456789ABC",)),
                        (self.s.create_key,(PASSWORD,KEY_PASSWORD)),(self.s.sign,("any",b"", "test.pdf",KEY_PASSWORD))]:
            with self.assertRaises(AccessDenied): fn(None,*args)

    def test_password_hash_and_session(self):
        token,uid,_=self.account("alice")
        with connect(self.db) as c:
            row=c.execute("SELECT * FROM accounts WHERE id=%s",(uid,)).fetchone()
            self.assertTrue(row["password_hash"].startswith("$argon2id$"))
            self.assertNotIn("totp_secret",row.keys())
            self.assertNotIn(token,str(c.execute("SELECT token_hash FROM sessions WHERE user_id=%s",(uid,)).fetchone()["token_hash"]))
        with self.assertRaises(AccessDenied): self.s.login("alice","wrong")
        self.assertEqual(self.s.identity(self.s.login("alice",PASSWORD))["username"],"alice")

    def test_session_logout_expiration_and_password_change(self):
        t,_,_=self.account("alice")
        self.clock+=IDLE_SECONDS+1
        with self.assertRaises(AccessDenied): self.s.identity(t)
        new=self.s.login("alice",PASSWORD)
        self.s.logout(new)
        with self.assertRaises(AccessDenied): self.s.identity(new)
        new=self.s.login("alice",PASSWORD)
        self.s.change_password(new,PASSWORD,"brand new account passphrase")
        with self.assertRaises(AccessDenied): self.s.identity(new)

    def test_rate_limit_persistent(self):
        for _ in range(5):
            with self.assertRaises(AccessDenied): self.s.login("unknown",PASSWORD)
        with self.assertRaises(RateLimited): SecurityService(self.db,self.keys).login("unknown",PASSWORD)

    def test_registration_approval_and_suspend(self):
        uid=self.s.register("pending","Pending User","pending@example.test",PASSWORD)
        with self.assertRaises(AccessDenied): self.s.login("pending",PASSWORD)
        self.s.admin_set_status(self.admin,uid,"rejected",ADMIN_PASSWORD)
        with self.assertRaises(AccessDenied): self.s.login("pending",PASSWORD)
        self.s.admin_set_status(self.admin,uid,"pending",ADMIN_PASSWORD)
        self.s.admin_set_status(self.admin,uid,"approved",ADMIN_PASSWORD)
        t=self.s.login("pending",PASSWORD)
        self.s.admin_set_status(self.admin,uid,"suspended",ADMIN_PASSWORD)
        with self.assertRaises(AccessDenied): self.s.identity(t)
        self.s.admin_set_status(self.admin,uid,"approved",ADMIN_PASSWORD)
        self.assertEqual(self.s.identity(self.s.login("pending",PASSWORD))["role"],"signer")

    def test_role_boundaries(self):
        alice,uid,_=self.account("alice")
        for fn,args in [(self.s.admin_users,()),(self.s.admin_dashboard,()),(self.s.admin_documents,()),
                        (self.s.admin_keys,()),(self.s.admin_verifications,()),(self.s.admin_events,()),
                        (self.s.admin_policy,()),(self.s.admin_set_status,(uid,"suspended",PASSWORD)),
                        (self.s.admin_create_user,("bob","Bob","bob@example.test",PASSWORD)),
                        (self.s.admin_reset_password,(uid,PASSWORD)),(self.s.admin_revoke_key,("x",PASSWORD)),
                        (self.s.admin_update_policy,(5,3,PASSWORD))]:
            for token in (None,alice):
                with self.assertRaises(AccessDenied): fn(token,*args)
        for fn,args in [(self.s.documents,()),(self.s.keys,()),(self.s.activity,()),(self.s.download,("123456789ABC",)),
                        (self.s.delete_copy,("123456789ABC",)),(self.s.create_key,(ADMIN_PASSWORD,KEY_PASSWORD)),
                        (self.s.sign,("any",b"","test.pdf",KEY_PASSWORD)),(self.s.revoke,("any",ADMIN_PASSWORD))]:
            with self.assertRaises(AccessDenied): fn(self.admin,*args)
        with self.assertRaises(AccessDenied): self.s.bootstrap_admin("another","Other","other@example.test",PASSWORD)
        self.assertNotIn("password_hash",self.s.admin_users(self.admin)[0])

    def test_temporary_credentials_reset(self):
        temp=self.s.admin_create_user(self.admin,"bob","Bob","bob@example.test",ADMIN_PASSWORD)
        t=self.s.login("bob",temp)
        self.assertEqual(self.s.identity(t)["must_change"],1)
        with self.assertRaises(AccessDenied): self.s.keys(t)
        with self.assertRaises(AccessDenied): self.s.sign(t,"x",b"","x.pdf",KEY_PASSWORD)
        with self.assertRaises(AccessDenied): self.s.verify(b"",token=t)
        self.s.change_password(t,temp,PASSWORD)
        with self.assertRaises(AccessDenied): self.s.identity(t)
        t=self.s.login("bob",PASSWORD)
        uid=self.s.identity(t)["id"]
        reset=self.s.admin_reset_password(self.admin,uid,ADMIN_PASSWORD)
        with self.assertRaises(AccessDenied): self.s.identity(t)
        with self.assertRaises(AccessDenied): self.s.login("bob",PASSWORD)
        t=self.s.login("bob",reset)
        self.assertEqual(self.s.identity(t)["must_change"],1)

    def test_account_and_session_mac(self):
        token,uid,_=self.account("alice")
        with connect(self.db) as c:
            c.execute("UPDATE accounts SET status='suspended' WHERE id=%s",(uid,))
        with self.assertRaises(AccessDenied): self.s.identity(token)
        with connect(self.db) as c:
            c.execute("UPDATE accounts SET status='approved' WHERE id=%s",(uid,))
            c.execute("UPDATE sessions SET last_seen=last_seen+1 WHERE user_id=%s",(uid,))
        with self.assertRaises(AccessDenied): self.s.identity(token)

    def test_policy_and_alerts(self):
        self.s.admin_update_policy(self.admin,5,3,ADMIN_PASSWORD)
        self.assertEqual(self.s.admin_policy(self.admin),{"idle_minutes":5,"login_attempts":3})
        self.assertEqual(self.s.verify(b"bad")["status"],"INVALID")
        self.assertEqual(self.s.admin_verifications(self.admin)[0]["result"],"INVALID")
        self.assertEqual(self.s.admin_events(self.admin,alerts_only=True)[0]["outcome"],"INVALID")
        with self.assertRaises(ValueError): self.s.admin_update_policy(self.admin,60,9,ADMIN_PASSWORD)

    def test_key_ownership_and_revocation(self):
        alice,_,_=self.account("alice")
        bob,_,_=self.account("bob")
        self.s.create_key(alice,PASSWORD,KEY_PASSWORD)
        sid=self.s.keys(alice)[0]["signer_id"]
        self.assertEqual(self.s.keys(bob),[])
        with self.assertRaises(AccessDenied): self.s.sign(bob,sid,make_pdf(),"test.pdf",KEY_PASSWORD)
        with self.assertRaises(AccessDenied): self.s.revoke(bob,sid,PASSWORD)
        self.s.revoke(alice,sid,PASSWORD)
        with self.assertRaises(AccessDenied): self.s.sign(alice,sid,make_pdf(),"test.pdf",KEY_PASSWORD)

    def test_end_to_end_service_boundary_with_mocked_cms(self):
        # Real RSA key, certificate, PDF, AES-GCM storage, registry and ownership.
        # Only pyHanko signing/validation is mocked; NOT a cryptographic integration pass.
        a,_,_=self.account("alice")
        b,_,_=self.account("bob")
        self.s.create_key(a,PASSWORD,KEY_PASSWORD)
        sid=self.s.keys(a)[0]["signer_id"]
        with patch("src.security.service.embed_pdf_signature",side_effect=lambda pdf,*args:pdf), patch("src.security.service.validate_embedded_signature",return_value=True):
            result=self.s.sign(a,sid,make_pdf(),"offer.pdf",KEY_PASSWORD)
            code=result["document_id"]
            self.assertEqual(self.s.download(a,code)[0],result["pdf"])
            self.assertEqual(self.s.documents(b),[])
            metadata=self.s.admin_documents(self.admin)[0]
            self.assertEqual(metadata["signed_sha256"],__import__("hashlib").sha256(result["pdf"]).hexdigest())
            self.assertNotIn("ciphertext",metadata)
            self.assertNotIn("document_id",metadata)
            self.assertNotIn("code",result)
            self.assertNotIn("cert_der",metadata)
            with self.assertRaises(AccessDenied): self.s.download(self.admin,code)
            with self.assertRaises(AccessDenied): self.s.delete_copy(self.admin,code)
            with self.assertRaises(AccessDenied): self.s.download(b,code)
            with self.assertRaises(AccessDenied): self.s.delete_copy(b,code)
            self.assertEqual(self.s.verify(result["pdf"])["status"],"VALID")
            self.assertEqual(self.s.verify(result["pdf"]+b"x")["status"],"INVALID")
            self.assertEqual(self.s.verify(make_pdf()+b"unregistered")["status"],"INVALID")
            self.assertEqual(self.s.verify(make_pdf()+b"unregistered")["reason"],self.s.verify(result["pdf"]+b"x")["reason"])
            with connect(self.db) as c:
                c.execute("UPDATE signed_documents SET document_name='tampered.pdf' WHERE document_id=%s",(code,))
            self.assertEqual(self.s.verify(result["pdf"])["status"],"INVALID")
            with connect(self.db) as c:
                c.execute("UPDATE signed_documents SET document_name='offer.pdf' WHERE document_id=%s",(code,))
            self.assertEqual(self.s.verify(result["pdf"])["status"],"VALID")
            self.s.admin_revoke_key(self.admin,sid,ADMIN_PASSWORD)
            self.assertEqual(self.s.verify(result["pdf"])["status"],"REVOKED")
            with connect(self.db) as c:
                original_revocation=c.execute("SELECT revoked_at FROM account_keys WHERE signer_id=%s",(sid,)).fetchone()["revoked_at"]
                c.execute("UPDATE account_keys SET revoked_at=NULL WHERE signer_id=%s",(sid,))
            self.assertEqual(self.s.verify(result["pdf"])["status"],"INVALID")
            with connect(self.db) as c:
                c.execute("UPDATE account_keys SET revoked_at=%s WHERE signer_id=%s",(original_revocation,sid))
            self.assertEqual(self.s.verify(result["pdf"])["status"],"REVOKED")
            self.s.delete_copy(a,code)
            with self.assertRaises(AccessDenied): self.s.download(a,code)
            self.assertEqual(self.s.verify(result["pdf"])["status"],"REVOKED")
            with connect(self.db) as c:
                self.assertIsNone(c.execute("SELECT ciphertext FROM account_documents WHERE document_id=%s",(code,)).fetchone()["ciphertext"])

    def test_audit_mac_detects_database_edit(self):
        a,_,_=self.account("alice")
        self.assertTrue(self.s.audit_integrity(a))
        with connect(self.db) as c:
            c.execute("UPDATE security_events SET outcome='ALTERED' WHERE id=(SELECT MIN(id) FROM security_events)")
        self.assertFalse(self.s.audit_integrity(a))

    @unittest.skipUnless(importlib.util.find_spec("pyhanko"),"pyHanko is unavailable")
    def test_real_v7_pdf_signature(self):
        a,_,_=self.account("alice")
        self.s.create_key(a,PASSWORD,KEY_PASSWORD)
        sid=self.s.keys(a)[0]["signer_id"]
        result=self.s.sign(a,sid,make_pdf(),"offer.pdf",KEY_PASSWORD)
        self.assertEqual(self.s.verify(result["pdf"])["status"],"VALID")
        self.assertEqual(self.s.verify(result["pdf"]+b"x")["status"],"INVALID")
        from pypdf import PdfReader
        from io import BytesIO
        reader=PdfReader(BytesIO(result["pdf"]))
        fields=reader.get_fields()
        self.assertEqual(len(fields),1)
        self.assertEqual(next(iter(fields.values())).get("/FT"),"/Sig")
        self.assertTrue(reader.pages[-1].get("/Annots"))


if __name__=="__main__": unittest.main()
