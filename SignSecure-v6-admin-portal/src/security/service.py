"""Server-side service boundary. Every private action requires a valid session and derives ownership
from that session, never from an arbitrary user_id supplied by a form.
"""
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography import x509
from cryptography.x509.oid import NameOID
from src.config import DB_PATH, KEYS_DIR, MAX_PDF_BYTES
from src.database.database import connect
from src.database.security_schema import initialize_security
from src.core.key_management import generate_key_pair, load_private_key, public_key_pem, public_key_fingerprint, load_public_key
from src.core.pdf_certificate import issue_certificate, validate_display_name
from src.core.hashing import sha256_hex
from src.core.pdf_handler import read_pdf
from src.core.embedded_pdf import prepare_signature_page, embed_pdf_signature, validate_embedded_signature
from src.core.signature_image import normalize_signature
from src.core.signed_pdf_workflow import MAX_SIGNED_BYTES
from src.database.signed_document_store import new_code, normalize_code, get_signed_document
from src.database.audit_manager import GENESIS, _digest, log_event
from src.security.crypto import (hash_password, check_password, password_bytes, digest_secret,
                                 seal, unseal, master_key, integrity_mac, account_mac)

IDLE_SECONDS = 30 * 60
LOGIN_ATTEMPTS = 5
ABSOLUTE_SECONDS = 8 * 60 * 60
MAX_STORAGE = 100 * 1024 * 1024
MAX_DOCUMENTS = 200
USERNAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{2,31}")
class AccessDenied(Exception): pass
class RateLimited(Exception): pass


def now():
    return int(time.time())


def username_normalized(value):
    if not isinstance(value, str) or not USERNAME_RE.fullmatch(value.strip().lower()):
        raise ValueError("Use a username of 3–32 letters, digits, periods, hyphens or underscores.")
    return value.strip().lower()


def email_normalized(value):
    if not isinstance(value,str) or not re.fullmatch(r"[^@\s]{1,64}@[^@\s.]+(?:\.[^@\s.]+)+",value.strip()) or len(value.strip())>254 or any(ord(ch)<32 for ch in value):
        raise ValueError("Enter a valid email address.")
    return value.strip()

class SecurityService:
    def __init__(self, db_path=DB_PATH, keys_dir=KEYS_DIR):
        self.db_path, self.keys_dir = Path(db_path), Path(keys_dir)
        # Refuse to manufacture a replacement key for an existing protected database.
        with connect(self.db_path) as c:
            has_table = c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='accounts'").fetchone()
            protected = has_table and c.execute("SELECT EXISTS(SELECT 1 FROM accounts)").fetchone()[0]
        if protected and not (self.keys_dir / "v5-master.key").is_file():
            raise RuntimeError("Restore the original local master key from a secure backup.")
        master_key(self.keys_dir)
        initialize_security(self.db_path, self.keys_dir)

    def _check_account(self, row):
        if not row or not hmac.compare_digest(row["account_mac"], account_mac(self.keys_dir,row)):
            raise AccessDenied("Account integrity check failed.")
        return row

    def _update_account(self, c, uid, **changes):
        row = dict(self._check_account(c.execute("SELECT * FROM accounts WHERE id=?", (uid,)).fetchone()))
        row.update(changes)
        values = [row[k] for k in ("email","password_hash","status","must_change")]
        c.execute("UPDATE accounts SET email=?,password_hash=?,status=?,must_change=?,account_mac=? WHERE id=?",
                  (*values,account_mac(self.keys_dir,row),uid))

    def _session_mac(self, digest, uid, created, seen):
        return integrity_mac(self.keys_dir,"v6-session",json.dumps([digest,uid,created,seen],separators=(",",":")).encode())

    def _policy(self,c):
        row=c.execute("SELECT * FROM security_policy WHERE id=1").fetchone()
        if row is None:
            return IDLE_SECONDS, LOGIN_ATTEMPTS
        idle,attempts=row["idle_seconds"],row["login_attempts"]
        expected=integrity_mac(self.keys_dir,"v6-policy",f"{idle}:{attempts}".encode())
        if not hmac.compare_digest(row["policy_mac"],expected) or not 5*60 <= idle <= IDLE_SECONDS or not 3 <= attempts <= LOGIN_ATTEMPTS:
            raise AccessDenied("Security policy integrity check failed.")
        return idle,attempts

    def _event(self, c, user_id, action, outcome):
        if not c.in_transaction:
            c.execute("BEGIN IMMEDIATE")
        tail = c.execute("SELECT entry_mac FROM security_events ORDER BY id DESC LIMIT 1").fetchone()
        previous = tail["entry_mac"] if tail else GENESIS
        ts = now()
        message = json.dumps([previous,user_id,action,outcome,ts], separators=(",",":"), ensure_ascii=False).encode("utf-8")
        mac = integrity_mac(self.keys_dir,"audit",message)
        c.execute("INSERT INTO security_events(user_id,action,outcome,timestamp,previous_mac,entry_mac) VALUES(?,?,?,?,?,?)",
                  (user_id,action,outcome,ts,previous,mac))

    def audit_integrity(self,token):
        with connect(self.db_path) as c:
            self._authenticate(c,token)
            previous=GENESIS
            for row in c.execute("SELECT * FROM security_events ORDER BY id"):
                message=json.dumps([previous,row["user_id"],row["action"],row["outcome"],row["timestamp"]],
                                   separators=(",",":"),ensure_ascii=False).encode("utf-8")
                if row["previous_mac"]!=previous or not hmac.compare_digest(row["entry_mac"],integrity_mac(self.keys_dir,"audit",message)):
                    return False
                previous=row["entry_mac"]
            return True

    def _key_mac(self, uid, signer_id, fingerprint, revoked_at):
        message=json.dumps([uid,signer_id,fingerprint,revoked_at],separators=(",",":")).encode("utf-8")
        return integrity_mac(self.keys_dir,"key-state",message)

    def _record_mac(self, uid, code, sid, name, orig_hash, signed_hash, cert_der, timestamp, fingerprint):
        message=json.dumps([uid,code,sid,name,orig_hash,signed_hash,sha256_hex(cert_der),timestamp,fingerprint],
                           separators=(",",":"),ensure_ascii=False).encode("utf-8")
        return integrity_mac(self.keys_dir,"signed-record",message)

    def _limit(self, buckets):
        # Shared persistent fixed-window counters: atomic across Streamlit tabs/processes.
        # Global buckets intentionally provide a conservative localhost cap, not per-IP protection.
        ts = now()
        blocked = False
        with connect(self.db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("DELETE FROM throttles WHERE window_start < ?", (ts - 86400,))
            for name, limit, period in buckets:
                row = c.execute("SELECT * FROM throttles WHERE bucket=?", (name,)).fetchone()
                start, hits = (row["window_start"], row["hits"]) if row and ts - row["window_start"] < period else (ts, 0)
                if hits >= limit:
                    blocked = True
                else:
                    c.execute("INSERT INTO throttles VALUES(?,?,?) ON CONFLICT(bucket) DO UPDATE SET window_start=excluded.window_start,hits=excluded.hits",
                              (name, start, hits + 1))
        if blocked:
            raise RateLimited("Too many attempts. Wait and try again.")

    def _authenticate(self, c, token, *, touch=True, allow_change=False, role=None):
        if not isinstance(token, str) or not 32 <= len(token) <= 128:
            raise AccessDenied("Login required.")
        if touch and not c.in_transaction:
            c.execute("BEGIN IMMEDIATE")
        digest = digest_secret(token)
        session=c.execute("SELECT * FROM sessions WHERE token_hash=?", (digest,)).fetchone()
        ts = now()
        idle,_=self._policy(c)
        if (not session or ts-session["last_seen"] >= idle or ts-session["created_at"] >= ABSOLUTE_SECONDS
                or not hmac.compare_digest(session["session_mac"],self._session_mac(digest,session["user_id"],session["created_at"],session["last_seen"]))):
            raise AccessDenied("Login required or session expired.")
        row=self._check_account(c.execute("SELECT * FROM accounts WHERE id=?", (session["user_id"],)).fetchone())
        if row["status"]!="approved":
            raise AccessDenied("Account is not approved or has been suspended.")
        if role is not None and row["role"]!=role:
            raise AccessDenied("This action is not permitted for your role.")
        if row["must_change"] and not allow_change:
            raise AccessDenied("Change your temporary password before continuing.")
        if touch:
            c.execute("UPDATE sessions SET last_seen=?,session_mac=? WHERE token_hash=?", (ts,self._session_mac(digest,row["id"],session["created_at"],ts),digest))
        return {k:row[k] for k in ("id","username","display_name","email","role","status","must_change")}

    def _signer(self,c,token):
        return self._authenticate(c,token,role="signer")

    def _admin(self,c,token):
        return self._authenticate(c,token,role="super_admin")

    def identity(self, token):
        with connect(self.db_path) as c:
            return self._authenticate(c, token, allow_change=True)

    def _insert_account(self,c,username,name,email,password,role,status,must_change=0):
        row={"id":uuid.uuid4().hex,"username":username_normalized(username),
             "display_name":validate_display_name(name),"email":email_normalized(email),
             "password_hash":hash_password(password),"role":role,"status":status,
             "must_change":must_change,"created_at":now()}
        try:
            c.execute("""INSERT INTO accounts(id,username,display_name,email,password_hash,role,status,must_change,created_at,account_mac)
                         VALUES(?,?,?,?,?,?,?,?,?,?)""",(*[row[k] for k in ("id","username","display_name","email","password_hash","role","status","must_change","created_at")],account_mac(self.keys_dir,row)))
        except sqlite3.IntegrityError as exc:
            raise ValueError("Username unavailable or administrator already exists.") from exc
        return row["id"]

    def register(self, username, display_name, email, password):
        self._limit([("registration:all", 12, 3600)])
        with connect(self.db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            uid=self._insert_account(c,username,display_name,email,password,"signer","pending")
            self._event(c,uid,"REGISTRATION","PENDING")
        return uid

    def bootstrap_admin(self,username,display_name,email,password):
        """Local trusted terminal only; never exposed as a browser action."""
        with connect(self.db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            if c.execute("SELECT 1 FROM accounts WHERE role='super_admin'").fetchone():
                raise AccessDenied("A Super Admin already exists. Bootstrap is disabled.")
            uid=self._insert_account(c,username,display_name,email,password,"super_admin","approved")
            self._event(c,uid,"ADMIN_BOOTSTRAP","SUCCESS")
        return uid

    def login(self, username, password):
        try: uname=username_normalized(username)
        except ValueError: uname="invalid"
        with connect(self.db_path) as c:
            _, attempts=self._policy(c)
        bucket="login:"+digest_secret(uname)
        try:
            self._limit([("login:all",60,900),(bucket,attempts,900)])
        except RateLimited:
            with connect(self.db_path) as c: self._event(c,None,"LOGIN","RATE_LIMITED")
            raise
        with connect(self.db_path) as c:
            row=c.execute("SELECT * FROM accounts WHERE username=?",(uname,)).fetchone()
        if row is None:
            hash_password("dummy process password "+secrets.token_hex(16))
            valid=False
        else:
            valid=check_password(password,row["password_hash"])
        token=secrets.token_urlsafe(32)
        failure="Invalid username or password."
        with connect(self.db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            current=c.execute("SELECT * FROM accounts WHERE username=?",(uname,)).fetchone()
            try:
                if not valid or not current or not hmac.compare_digest(current["password_hash"],row["password_hash"]):
                    raise AccessDenied(failure)
                self._check_account(current)
                if current["status"]!="approved":
                    failure="Account is awaiting administrator approval or is unavailable."
                    raise AccessDenied(failure)
            except AccessDenied:
                self._event(c,current["id"] if current else None,"LOGIN","FAILED")
            else:
                ts=now(); digest=digest_secret(token); idle,_=self._policy(c)
                c.execute("DELETE FROM sessions WHERE created_at<=? OR last_seen<=?",(ts-ABSOLUTE_SECONDS,ts-idle))
                c.execute("INSERT INTO sessions(token_hash,user_id,created_at,last_seen,session_mac) VALUES(?,?,?,?,?)",
                          (digest,current["id"],ts,ts,self._session_mac(digest,current["id"],ts,ts)))
                c.execute("DELETE FROM throttles WHERE bucket=?",(bucket,))
                self._event(c,current["id"],"LOGIN","SUCCESS")
                return token
        raise AccessDenied(failure)

    def logout(self, token):
        if isinstance(token, str):
            with connect(self.db_path) as c:
                row = c.execute("SELECT user_id FROM sessions WHERE token_hash=?", (digest_secret(token),)).fetchone()
                c.execute("DELETE FROM sessions WHERE token_hash=?", (digest_secret(token),))
                if row: self._event(c, row["user_id"], "LOGOUT", "SUCCESS")

    def _reauth(self, token, password, purpose, role=None, allow_change=False):
        with connect(self.db_path) as c:
            user = self._authenticate(c, token, role=role, allow_change=allow_change)
        self._limit([("reauth:" + purpose + ":" + user["id"], 8, 900)])
        with connect(self.db_path) as c:
            current = self._authenticate(c, token, role=role, allow_change=allow_change)
            stored = c.execute("SELECT password_hash FROM accounts WHERE id=?", (current["id"],)).fetchone()[0]
        if not check_password(password, stored):
            with connect(self.db_path) as c: self._event(c, user["id"], purpose, "FAILED")
            raise AccessDenied("Password confirmation failed.")
        return user

    def create_key(self, token, password, passphrase):
        user = self._reauth(token, password, "CREATE_KEY", role="signer")
        password_bytes(passphrase, new=True)
        if hmac.compare_digest(password.encode("utf-8"), passphrase.encode("utf-8")):
            raise ValueError("Use a signing passphrase different from your account password.")
        sid = "v6_" + uuid.uuid4().hex
        with connect(self.db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            current = self._signer(c, token)
            if c.execute("SELECT COUNT(*) FROM account_keys WHERE user_id=? AND revoked_at IS NULL", (current["id"],)).fetchone()[0] >= 3:
                raise ValueError("At most three active signing keys are allowed.")
            public, path = generate_key_pair(sid, passphrase, "RSA-PSS-SHA256", self.keys_dir)
            try:
                fingerprint = public_key_fingerprint(public)
                c.execute("INSERT INTO signers(signer_id,signer_name,algorithm,public_key_pem,fingerprint) VALUES(?,?,?,?,?)",
                          (sid, current["display_name"], "RSA-PSS-SHA256", public_key_pem(public).decode("ascii"), fingerprint))
                c.execute("INSERT INTO account_keys VALUES(?,?,NULL,?)", (sid, current["id"], self._key_mac(current["id"],sid,fingerprint,None)))
                self._event(c, current["id"], "CREATE_KEY", "SUCCESS")
            except Exception:
                path.unlink(missing_ok=True)
                raise
        return fingerprint

    def keys(self, token):
        with connect(self.db_path) as c:
            user = self._signer(c, token)
            return [dict(r) for r in c.execute("""SELECT k.signer_id,k.revoked_at,s.fingerprint,s.registered_at
             FROM account_keys k JOIN signers s ON s.signer_id=k.signer_id WHERE k.user_id=? ORDER BY s.registered_at DESC""", (user["id"],))]

    def revoke(self, token, signer_id, password):
        user = self._reauth(token, password, "REVOKE_KEY", role="signer")
        with connect(self.db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            current = self._signer(c, token)
            owned=self._owned_key(c,current["id"],signer_id)
            revoked=now()
            updated_mac=self._key_mac(current["id"],signer_id,owned["fingerprint"],revoked)
            if c.execute("UPDATE account_keys SET revoked_at=?,key_mac=? WHERE signer_id=? AND user_id=? AND revoked_at IS NULL",
                         (revoked,updated_mac,signer_id,current["id"])).rowcount != 1:
                raise AccessDenied("Signing key is unavailable.")
            self._event(c, user["id"], "REVOKE_KEY", "SUCCESS")

    def _owned_key(self, c, user_id, signer_id):
        row = c.execute("""SELECT s.*,k.revoked_at,k.key_mac FROM signers s JOIN account_keys k ON k.signer_id=s.signer_id
                          WHERE k.user_id=? AND k.signer_id=? AND k.revoked_at IS NULL""", (user_id, signer_id)).fetchone()
        if not row or not hmac.compare_digest(row["key_mac"],self._key_mac(user_id,signer_id,row["fingerprint"],row["revoked_at"])):
            raise AccessDenied("Signing key is unavailable or its registry integrity check failed.")
        return row

    def sign(self, token, signer_id, pdf, name, image, passphrase):
        with connect(self.db_path) as c:
            user = self._signer(c, token)
        self._limit([("sign:all", 30, 900), ("sign:" + user["id"], 8, 900)])
        with connect(self.db_path) as c:
            current = self._signer(c, token)
            signer = dict(self._owned_key(c, current["id"], signer_id))
            if signer["signer_name"] != current["display_name"]:
                raise AccessDenied("Signing identity information does not match the account.")
        password_bytes(passphrase)
        try:
            private = load_private_key(signer_id, passphrase, self.keys_dir)
        except (ValueError, OSError):
            with connect(self.db_path) as c: self._event(c, user["id"], "SIGN", "FAILED")
            raise AccessDenied("Signing key could not be unlocked.")
        if public_key_fingerprint(private.public_key()) != signer["fingerprint"]:
            raise AccessDenied("Registered signing key mismatch.")
        if not isinstance(name, str) or not 1 <= len(name) <= 200 or any(ord(ch)<32 for ch in name):
            raise ValueError("Invalid PDF filename.")
        read_pdf(pdf)
        from src.security.uploads import check_pdf
        check_pdf(pdf)
        normalize_signature(image)
        cert = issue_certificate(private, signer["signer_name"])
        code = new_code()
        signed = embed_pdf_signature(prepare_signature_page(pdf, image, code), private, cert, code)
        if len(signed) > MAX_SIGNED_BYTES:
            raise ValueError("Signed PDF exceeds the size limit.")
        cert_der = cert.public_bytes(serialization.Encoding.DER)
        if not validate_embedded_signature(signed, cert_der, code):
            raise ValueError("Generated signature did not pass validation.")
        name = Path(name.replace("\\","/")).name
        filename = Path(name).stem + "_Signed.pdf"
        encrypted = seal(self.keys_dir, signed, "pdf:" + user["id"] + ":" + code)
        signed_hash = sha256_hex(signed)
        record_time = datetime.now(timezone.utc).isoformat()
        with connect(self.db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            current = self._signer(c, token)
            self._owned_key(c, current["id"], signer_id)  # revocation checked again before commit
            quota = c.execute("SELECT COUNT(*),COALESCE(SUM(CASE WHEN ciphertext IS NOT NULL THEN byte_count ELSE 0 END),0) FROM account_documents WHERE user_id=?", (user["id"],)).fetchone()
            if quota[0] >= MAX_DOCUMENTS or quota[1] + len(signed) > MAX_STORAGE:
                raise ValueError("Document quota reached. Remove stored PDF copies or contact the local administrator.")
            c.execute("INSERT INTO signed_documents VALUES(?,?,?,?,?,?,?)",
                      (code, signer_id, name, sha256_hex(pdf), signed_hash, cert_der, record_time))
            registry_mac = self._record_mac(user["id"], code, signer_id, name, sha256_hex(pdf), signed_hash,
                                            cert_der, record_time, signer["fingerprint"])
            c.execute("INSERT INTO account_documents VALUES(?,?,?,?,?,?)", (code, user["id"], encrypted, len(signed), filename, registry_mac))
            # Append signing registry, encrypted PDF, and audit information atomically.
            tail = c.execute("SELECT entry_hash FROM audit_history ORDER BY id DESC LIMIT 1").fetchone()
            previous = tail["entry_hash"] if tail else GENESIS
            details = {"signer": signer_id, "document_name": name, "document_hash": signed_hash, "action": "SIGN",
                       "verification_status": "SIGNED", "timestamp": record_time}
            entry_hash = _digest(previous, details)
            c.execute("""INSERT INTO audit_history(signer,document_name,document_hash,action,verification_status,timestamp,previous_hash,entry_hash)
                         VALUES(?,?,?,?,?,?,?,?)""",
                      (signer_id, name, signed_hash, "SIGN", "SIGNED", record_time, previous, entry_hash))
            self._event(c, user["id"], "SIGN", "SUCCESS")
        return {"pdf": signed, "code": code, "filename": filename}

    def documents(self, token):
        with connect(self.db_path) as c:
            user = self._signer(c, token)
            return [dict(r) for r in c.execute("""SELECT d.verification_code,d.download_name,d.byte_count,
                d.ciphertext IS NOT NULL AS stored,s.created_at,k.revoked_at
                FROM account_documents d JOIN signed_documents s ON s.verification_code=d.verification_code
                JOIN account_keys k ON k.signer_id=s.signer_id
                WHERE d.user_id=? ORDER BY s.created_at DESC""", (user["id"],))]

    def download(self, token, code):
        with connect(self.db_path) as c:
            user = self._signer(c, token)
            row = c.execute("SELECT ciphertext,download_name FROM account_documents WHERE user_id=? AND verification_code=?",
                            (user["id"], normalize_code(code))).fetchone()
            if not row or row["ciphertext"] is None:
                raise AccessDenied("Document unavailable.")
            return unseal(self.keys_dir, row["ciphertext"], "pdf:" + user["id"] + ":" + normalize_code(code)), row["download_name"]

    def delete_copy(self, token, code):
        with connect(self.db_path) as c:
            user = self._signer(c, token)
            if c.execute("UPDATE account_documents SET ciphertext=NULL WHERE user_id=? AND verification_code=?",
                         (user["id"], normalize_code(code))).rowcount != 1:
                raise AccessDenied("Document unavailable.")
            self._event(c, user["id"], "DELETE_COPY", "SUCCESS")

    def activity(self, token):
        with connect(self.db_path) as c:
            user = self._signer(c, token)
            return [dict(r) for r in c.execute("SELECT action,outcome,timestamp FROM security_events WHERE user_id=? ORDER BY id DESC LIMIT 200", (user["id"],))]

    def verify(self, pdf, code, token=None):
        self._limit([("verify:all", 60, 60)])
        actor = None
        if token is not None:
            with connect(self.db_path) as c:
                actor = self._authenticate(c,token)["id"]
        answer = {"status":"INVALID", "reason":"This PDF and code could not be verified."}
        record = None
        digest = None
        try:
            if not isinstance(pdf, bytes) or not pdf.startswith(b"%PDF-") or len(pdf)>MAX_SIGNED_BYTES:
                raise ValueError("Invalid upload.")
            digest = sha256_hex(pdf)
            candidate = get_signed_document(normalize_code(code), self.db_path)
            if candidate is None or not hmac.compare_digest(digest, candidate["signed_sha256"]):
                raise ValueError("No matching record.")
            # Parse only a byte-for-byte matching PDF already signed and registered on this service.
            record = candidate
            cert = x509.load_der_x509_certificate(record["cert_der"])
            names=cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if len(names)!=1 or names[0].value!=record["signer_name"]:
                raise ValueError("Signer name does not match the protected certificate.")
            trusted = load_public_key(record["public_key_pem"].encode("ascii"))
            fingerprint = public_key_fingerprint(trusted)
            if fingerprint != record["fingerprint"] or public_key_fingerprint(cert.public_key()) != fingerprint:
                raise ValueError("Certificate does not match registered key.")
            if not validate_embedded_signature(pdf, record["cert_der"], record["verification_code"]):
                raise ValueError("Cryptographic signature invalid.")
            with connect(self.db_path) as c:
                row = c.execute("""SELECT k.revoked_at,k.user_id,k.key_mac,a.status,ad.user_id AS document_owner,ad.registry_mac FROM signed_documents d
                    LEFT JOIN account_keys k ON k.signer_id=d.signer_id
                    LEFT JOIN accounts a ON a.id=k.user_id LEFT JOIN account_documents ad ON ad.verification_code=d.verification_code WHERE d.verification_code=?""", (record["verification_code"],)).fetchone()
                if row is None:
                    raise ValueError("Missing registry entry.")
            if row["user_id"] and row["registry_mac"]:
                if not row["user_id"] or row["document_owner"] != row["user_id"] or not row["registry_mac"]:
                    raise ValueError("Missing authenticated ownership record.")
                if not hmac.compare_digest(row["key_mac"],self._key_mac(row["user_id"],record["signer_id"],fingerprint,row["revoked_at"])):
                    raise ValueError("Protected key state failed integrity validation.")
                expected = self._record_mac(row["user_id"],record["verification_code"],record["signer_id"],
                    record["document_name"],record["original_sha256"],record["signed_sha256"],
                    record["cert_der"],record["created_at"],fingerprint)
                if not hmac.compare_digest(row["registry_mac"],expected):
                    raise ValueError("Protected signing record failed integrity validation.")
                with connect(self.db_path) as c:
                    owner=self._check_account(c.execute("SELECT * FROM accounts WHERE id=?",(row["user_id"],)).fetchone())
                    if owner["display_name"]!=record["signer_name"] or owner["role"]!="signer":
                        raise ValueError("Signer account does not match certificate.")
            else:
                raise ValueError("Legacy document lacks an authenticated ownership record.")
            if row["revoked_at"] is not None or owner["status"]!="approved":
                answer = {"status":"REVOKED", "reason":"Signing identity has been revoked or disabled. Do not rely on this signature."}
            else:
                answer = {"status":"VALID", "reason":"Embedded signature and original signed file match.",
                          "signer":record["signer_name"], "identity":"Self-asserted identity; not independently verified",
                          "signed_at":record["created_at"]}
        except Exception:
            # Never reveal which part of a failed verification was incorrect or expose internal errors.
            pass
        log_event("VERIFY",record["signer_id"] if record else None,
                  record["document_name"] if record else None,digest,answer["status"],self.db_path)
        with connect(self.db_path) as c: self._event(c, actor, "VERIFY", answer["status"])
        return answer

    def change_password(self, token, old, new):
        user = self._reauth(token, old, "CHANGE_PASSWORD", allow_change=True)
        if hmac.compare_digest(old.encode("utf-8"), new.encode("utf-8")):
            raise ValueError("Choose a different password.")
        updated = hash_password(new)
        with connect(self.db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            current = self._authenticate(c, token, allow_change=True)
            stored = c.execute("SELECT password_hash FROM accounts WHERE id=?", (current["id"],)).fetchone()[0]
            if not check_password(old, stored):
                raise AccessDenied("Password confirmation failed.")
            self._update_account(c,user["id"],password_hash=updated,must_change=0)
            c.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
            self._event(c, user["id"], "CHANGE_PASSWORD", "SUCCESS")

    # Super Admin: every read/write checks the administrator role. No PDF bytes,
    # PEM files or credential hashes are selected by any administrative endpoint.
    def admin_users(self,token):
        with connect(self.db_path) as c:
            self._admin(c,token)
            rows=c.execute("""SELECT id,username,display_name,email,role,status,must_change,created_at
                FROM accounts ORDER BY created_at DESC LIMIT 5000""")
            return [dict(r) for r in rows]

    def admin_dashboard(self,token):
        with connect(self.db_path) as c:
            self._admin(c,token)
            counts={r["status"]:r["n"] for r in c.execute("SELECT status,COUNT(*) AS n FROM accounts WHERE role='signer' GROUP BY status")}
            metrics={s:counts.get(s,0) for s in ("pending","approved","rejected","suspended")}
            metrics["documents"]=c.execute("SELECT COUNT(*) FROM signed_documents").fetchone()[0]
            metrics["keys"]=c.execute("SELECT COUNT(*) FROM account_keys WHERE revoked_at IS NULL").fetchone()[0]
            metrics["revoked_keys"]=c.execute("SELECT COUNT(*) FROM account_keys WHERE revoked_at IS NOT NULL").fetchone()[0]
            metrics["verifications"]=c.execute("SELECT COUNT(*) FROM audit_history WHERE action='VERIFY'").fetchone()[0]
            metrics["alerts"]=c.execute("SELECT COUNT(*) FROM security_events WHERE timestamp>=? AND outcome IN ('FAILED','RATE_LIMITED','INVALID','REVOKED')",(now()-86400,)).fetchone()[0]
            return metrics

    def admin_documents(self,token):
        with connect(self.db_path) as c:
            self._admin(c,token)
            return [dict(r) for r in c.execute("""SELECT s.verification_code,s.document_name,s.created_at,
                a.username,a.display_name,s.original_sha256,s.signed_sha256,d.byte_count,
                (d.ciphertext IS NOT NULL) AS stored,k.revoked_at,a.status AS owner_status
                FROM signed_documents s LEFT JOIN account_documents d ON d.verification_code=s.verification_code
                LEFT JOIN accounts a ON a.id=d.user_id LEFT JOIN account_keys k ON k.signer_id=s.signer_id
                ORDER BY s.created_at DESC LIMIT 5000""")]

    def admin_keys(self,token):
        with connect(self.db_path) as c:
            self._admin(c,token)
            return [dict(r) for r in c.execute("""SELECT k.signer_id,a.username,a.display_name,a.status AS owner_status,
                s.fingerprint,s.algorithm,s.registered_at,k.revoked_at
                FROM account_keys k JOIN accounts a ON a.id=k.user_id JOIN signers s ON s.signer_id=k.signer_id
                ORDER BY s.registered_at DESC LIMIT 5000""")]

    def admin_events(self,token,alerts_only=False):
        with connect(self.db_path) as c:
            self._admin(c,token)
            clause="WHERE e.outcome IN ('FAILED','RATE_LIMITED','INVALID','REVOKED')" if alerts_only else ""
            return [dict(r) for r in c.execute("""SELECT e.id,COALESCE(a.username,'guest / unknown') AS actor,
                e.action,e.outcome,e.timestamp FROM security_events e LEFT JOIN accounts a ON a.id=e.user_id """
                +clause+" ORDER BY e.id DESC LIMIT 5000")]

    def admin_verifications(self,token):
        with connect(self.db_path) as c:
            self._admin(c,token)
            return [dict(r) for r in c.execute("""SELECT h.id,h.timestamp,h.document_name,h.document_hash,
                h.verification_status AS result,a.username AS signer_account
                FROM audit_history h LEFT JOIN account_keys k ON k.signer_id=h.signer
                LEFT JOIN accounts a ON a.id=k.user_id WHERE h.action='VERIFY' ORDER BY h.id DESC LIMIT 5000""")]

    def _admin_target(self,c,uid):
        row=self._check_account(c.execute("SELECT * FROM accounts WHERE id=?",(uid,)).fetchone())
        if row["role"]!="signer":
            raise AccessDenied("Administrative operations target signer accounts only.")
        return row

    def admin_set_status(self,token,uid,status,password):
        self._reauth(token,password,"ADMIN_STATUS",role="super_admin")
        with connect(self.db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            admin=self._admin(c,token)
            row=self._admin_target(c,uid)
            permitted={"pending":{"approved","rejected"},"approved":{"suspended"},
                       "suspended":{"approved"},"rejected":{"pending"}}
            if status not in permitted.get(row["status"],set()):
                raise ValueError("Invalid account status transition.")
            self._update_account(c,uid,status=status)
            c.execute("DELETE FROM sessions WHERE user_id=?",(uid,))
            self._event(c,admin["id"],"ADMIN_STATUS:"+uid,status.upper())

    def admin_create_user(self,token,username,name,email,password):
        self._reauth(token,password,"ADMIN_CREATE",role="super_admin")
        temporary=secrets.token_urlsafe(24)
        with connect(self.db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            admin=self._admin(c,token)
            uid=self._insert_account(c,username,name,email,temporary,"signer","approved",1)
            self._event(c,admin["id"],"ADMIN_CREATE:"+uid,"SUCCESS")
        return temporary

    def admin_reset_password(self,token,uid,password):
        self._reauth(token,password,"ADMIN_RESET",role="super_admin")
        temporary=secrets.token_urlsafe(24)
        hashed=hash_password(temporary)
        with connect(self.db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            admin=self._admin(c,token)
            row=self._admin_target(c,uid)
            if row["status"]!="approved":
                raise ValueError("Only approved signer accounts can receive a temporary password.")
            self._update_account(c,uid,password_hash=hashed,must_change=1)
            c.execute("DELETE FROM sessions WHERE user_id=?",(uid,))
            self._event(c,admin["id"],"ADMIN_RESET:"+uid,"SUCCESS")
        return temporary

    def admin_revoke_key(self,token,sid,password):
        self._reauth(token,password,"ADMIN_REVOKE",role="super_admin")
        with connect(self.db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            admin=self._admin(c,token)
            row=c.execute("""SELECT k.*,s.fingerprint FROM account_keys k JOIN signers s ON s.signer_id=k.signer_id
                WHERE k.signer_id=? AND k.revoked_at IS NULL""",(sid,)).fetchone()
            if not row or not hmac.compare_digest(row["key_mac"],self._key_mac(row["user_id"],sid,row["fingerprint"],None)):
                raise AccessDenied("Key unavailable or integrity check failed.")
            ts=now()
            c.execute("UPDATE account_keys SET revoked_at=?,key_mac=? WHERE signer_id=?",
                      (ts,self._key_mac(row["user_id"],sid,row["fingerprint"],ts),sid))
            self._event(c,admin["id"],"ADMIN_REVOKE:"+sid,"SUCCESS")

    def admin_policy(self,token):
        with connect(self.db_path) as c:
            self._admin(c,token)
            idle,attempts=self._policy(c)
            return {"idle_minutes":idle//60,"login_attempts":attempts}

    def admin_update_policy(self,token,idle_minutes,login_attempts,password):
        self._reauth(token,password,"ADMIN_POLICY",role="super_admin")
        if type(idle_minutes) is not int or type(login_attempts) is not int or not 5<=idle_minutes<=30 or not 3<=login_attempts<=5:
            raise ValueError("Policy must stay within the approved security bounds.")
        with connect(self.db_path) as c:
            c.execute("BEGIN IMMEDIATE")
            admin=self._admin(c,token)
            idle=idle_minutes*60
            c.execute("""INSERT INTO security_policy VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET
                idle_seconds=excluded.idle_seconds,login_attempts=excluded.login_attempts,policy_mac=excluded.policy_mac""",
                (idle,login_attempts,integrity_mac(self.keys_dir,"v6-policy",f"{idle}:{login_attempts}".encode())))
            self._event(c,admin["id"],"ADMIN_POLICY","SUCCESS")
