"""Authenticated UI. The service remains the authority, not visibility of widgets."""
from datetime import datetime, timezone
from html import escape
import streamlit as st
from src.security.service import AccessDenied, RateLimited
from src.ui.common import heading, section, metric, format_time
from src.core.signature_image import normalize_signature

def switch(page):
    st.session_state["public_page"] = page

def notice_error(exc):
    if isinstance(exc, (AccessDenied, RateLimited, ValueError)):
        st.error(str(exc))
    else:
        st.error("The operation could not be completed. Please try again or contact the local administrator.")

def public(service):
    left, right = st.columns([1.5, 1])
    with left:
        st.markdown('<div class="ss-brand ss-public-brand"><div class="ss-brand-mark">S</div><div><strong>Sign<span>Secure</span></strong><small>DOCUMENT SECURITY</small></div></div>', unsafe_allow_html=True)
    with right:
        a,b,c = st.columns(3)
        for column, label, page in ((a,"Verify","verify"),(b,"Login","login"),(c,"Create account","register")):
            with column: st.button(label, use_container_width=True, on_click=switch, args=(page,), key="public_"+page)
    page = st.session_state.get("public_page", "verify")
    if page == "login":
        login(service)
    elif page == "register":
        register(service)
    else:
        heading("Verify a document", "Check whether a signed PDF matches its registered digital signature. No account required.")
        verify(service)

def login(service):
    heading("Log in", "Signers and Super Admin use this same login page.")
    _, mid, _ = st.columns([1,2,1])
    with mid:
        with st.container(border=True):
            with st.form("login_form", clear_on_submit=True):
                username = st.text_input("Username", max_chars=32)
                password = st.text_input("Password", type="password", max_chars=256)
                go = st.form_submit_button("Log in securely", type="primary", use_container_width=True)
            if go:
                try:
                    token = service.login(username, password)
                    st.session_state.clear()
                    st.session_state["session_token"] = token
                    st.rerun()
                except Exception as exc: notice_error(exc)
            st.caption("New registrations require approval. Contact the administrator if you need account access or a password reset.")
            st.button("Create a new account", on_click=switch, args=("register",), key="login_register")

def register(service):
    heading("Create an account", "Submit your registration for administrator approval.")
    _,mid,_=st.columns([1,2,1])
    with mid:
        with st.container(border=True):
            with st.form("register_form",clear_on_submit=True):
                name=st.text_input("Full name",max_chars=64)
                username=st.text_input("Username",max_chars=32)
                email=st.text_input("Email address",max_chars=254)
                password=st.text_input("Password (12+ characters)",type="password",max_chars=256)
                repeat=st.text_input("Confirm password",type="password",max_chars=256)
                submit=st.form_submit_button("Request account",type="primary",use_container_width=True)
            if submit:
                try:
                    if password!=repeat: raise ValueError("Passwords do not match.")
                    service.register(username,name,email,password)
                    st.success("Registration submitted. Wait for administrator approval before logging in.")
                except Exception as exc: notice_error(exc)
            st.caption("Your name and email are self-reported. Approval grants access, not legal identity verification.")
            st.button("Return to login",on_click=switch,args=("login",))

def verify(service, token=None):
    a,b = st.columns([1.4,1], gap="large")
    with a:
        with st.container(border=True):
            section("Check document integrity")
            pdf = st.file_uploader("Signed PDF", type=["pdf"], key="verify_pdf_v6")
            code = st.text_input("12-character verification code", max_chars=12, placeholder="7K3M9X2P4R8T")
            if st.button("Verify PDF", type="primary", use_container_width=True, disabled=pdf is None or len(code.strip())!=12):
                try:
                    with st.spinner("Validating the signed PDF…"):
                        result=service.verify(pdf.getvalue(),code,token)
                    if result["status"]=="VALID":
                        st.success("VALID — signed file and embedded signature match.")
                        st.write("Signer:", result["signer"])
                        st.caption(result["identity"])
                        st.caption("Recorded signing time: "+format_time(result["signed_at"]))
                    else:
                        st.error(result["reason"])
                except Exception as exc: notice_error(exc)
    with b:
        with st.container(border=True):
            section("Verification checks")
            st.markdown("**Exact document integrity**\n\nThe received file must match the signed PDF.\n\n**Cryptographic signature**\n\nThe embedded signature must match the registered certificate.\n\n**Key status**\n\nRevoked signing identities are rejected.")
            st.caption("A valid signature does not establish an independently verified real-world identity.")

def nav(page):
    st.session_state["private_page"] = page

def workspace(service, token, user):
    names = ["Overview","Sign Document","My Documents","Verify Document","My Signing Keys","My Activity","Account Settings"]
    with st.sidebar:
        st.markdown('<div class="ss-brand"><div class="ss-brand-mark">S</div><div><strong>Sign<span>Secure</span></strong><small>PRIVATE WORKSPACE</small></div></div>', unsafe_allow_html=True)
        st.markdown(f'<div class="ss-sidebar-foot"><span class="ss-live-dot"></span>{escape(user["display_name"])}<small>{escape(user["username"])}</small></div>', unsafe_allow_html=True)
        page=st.radio("Navigation",names,key="private_page",label_visibility="collapsed")
        if st.button("Logout",use_container_width=True):
            service.logout(token)
            st.session_state.clear()
            st.rerun()
    try:
        if page=="Overview": overview(service,token,user)
        elif page=="Sign Document": signing(service,token)
        elif page=="My Documents": documents(service,token)
        elif page=="Verify Document":
            heading("Verify document","Validate a PDF and its verification code.")
            verify(service,token)
        elif page=="My Signing Keys": keys(service,token)
        elif page=="My Activity": activity(service,token)
        elif page=="Account Settings": settings(service,token,user)
    except AccessDenied as exc:
        st.error(str(exc))
    except Exception:
        st.error("Unable to load this workspace. Please try again or contact the local administrator.")

def overview(service,token,user):
    heading("Your workspace", f"Welcome, {user['display_name']}. Manage your own signing identities and PDFs.")
    docs=service.documents(token); keys_=service.keys(token); events=service.activity(token)
    a,b,c=st.columns(3)
    with a: metric("Signed documents",len(docs),"Your registered PDFs")
    with b: metric("Active keys",sum(k["revoked_at"] is None for k in keys_),"Your signing identities","blue")
    with c: metric("Recent activity",len(events),"Up to 200 events","gold")
    l,r=st.columns(2)
    with l:
        with st.container(border=True):
            section("Sign a PDF","Upload a document and a handwritten signature image.")
            st.button("Sign document",type="primary",use_container_width=True,on_click=nav,args=("Sign Document",))
    with r:
        with st.container(border=True):
            section("My documents","Browse and download your own signed documents.")
            st.button("Open my documents",use_container_width=True,on_click=nav,args=("My Documents",))
    st.caption("Local educational signing service. Your display name is not independently identity-verified.")

def signing(service,token):
    heading("Sign document","Create a signed PDF with your own encrypted signing key.")
    available=[k for k in service.keys(token) if k["revoked_at"] is None]
    if not available:
        st.warning("Create an active signing key first.")
        st.button("Create my signing key",type="primary",on_click=nav,args=("My Signing Keys",))
        return
    choices={k["signer_id"]:k["fingerprint"][:16]+"…" for k in available}
    l,r=st.columns([1.4,1],gap="large")
    normalized=None
    with l:
        with st.container(border=True):
            section("Document and handwritten signature")
            pdf=st.file_uploader("Original PDF",type=["pdf"],key="sign_pdf_v6")
            image=st.file_uploader("Signature photo",type=["png","jpg","jpeg"],key="sign_image_v6")
            if image:
                try:
                    normalized=normalize_signature(image.getvalue())
                    st.image(normalized,width=230,caption="Signature image preview")
                except ValueError as exc: st.error(str(exc))
            st.caption("The signature and code are added at the bottom-right of the existing last page. Reserve a blank space.")
    with r:
        with st.container(border=True):
            section("Authorize signing")
            sid=st.selectbox("My active signing key",list(choices),format_func=lambda x:choices[x])
            with st.form("sign_v6",clear_on_submit=True):
                password=st.text_input("Signing-key passphrase",type="password",max_chars=256)
                submit=st.form_submit_button("Digitally sign PDF",type="primary",use_container_width=True)
            if submit:
                st.session_state.pop("v6_signed_result",None)
                if pdf is None or normalized is None: st.error("Upload a PDF and a valid signature image.")
                else:
                    try:
                        with st.spinner("Signing and validating document…"):
                            result=service.sign(token,sid,pdf.getvalue(),pdf.name,image.getvalue(),password)
                        st.session_state["v6_signed_result"]=result["code"]
                    except Exception as exc: notice_error(exc)
    code=st.session_state.get("v6_signed_result")
    if code:
        try:
            data,name=service.download(token,code)
            with st.container(border=True):
                st.success("Signed PDF ready")
                st.caption(name)
                st.code(code,language=None)
                st.download_button("Download signed PDF",data,file_name=name,mime="application/pdf",type="primary")
        except AccessDenied:
            st.session_state.pop("v6_signed_result",None)

def documents(service,token):
    heading("My documents","Only documents owned by your account appear here.")
    rows=service.documents(token)
    if not rows: st.info("No signed documents yet."); return
    st.dataframe([{"Document":r["download_name"],"Code":r["verification_code"],"Date":format_time(r["created_at"]),
                   "Stored copy":"Available" if r["stored"] else "Removed","Key":"Revoked" if r["revoked_at"] else "Active"}
                  for r in rows],hide_index=True,use_container_width=True)
    stored=[r for r in rows if r["stored"]]
    if stored:
        lookup={r["verification_code"]:r["download_name"] for r in stored}
        code=st.selectbox("Choose document",list(lookup),format_func=lambda x:lookup[x]+" • "+x)
        if st.button("Prepare download"):
            try:
                data,name=service.download(token,code)
                st.download_button("Download selected PDF",data,file_name=name,mime="application/pdf",type="primary")
            except Exception as exc: notice_error(exc)
        confirm=st.checkbox("Remove the stored copy (the signed document's verification record stays registered)")
        if st.button("Remove stored copy",disabled=not confirm):
            try:
                service.delete_copy(token,code)
                st.rerun()
            except Exception as exc: notice_error(exc)

def keys(service,token):
    heading("My signing keys","Generate, rotate or revoke your own RSA-3072 signing keys.")
    a,b=st.columns([1,1],gap="large")
    with a:
        with st.container(border=True):
            section("Generate a signing key")
            with st.form("generate_v6",clear_on_submit=True):
                password=st.text_input("Confirm account password",type="password",max_chars=256)
                passphrase=st.text_input("New signing-key passphrase (12+ characters)",type="password",max_chars=256)
                repeat=st.text_input("Confirm signing passphrase",type="password",max_chars=256)
                submit=st.form_submit_button("Generate key",type="primary",use_container_width=True)
            if submit:
                try:
                    if passphrase!=repeat: raise ValueError("Passphrases do not match.")
                    service.create_key(token,password,passphrase)
                    st.success("New signing identity created.")
                except Exception as exc: notice_error(exc)
    owned=service.keys(token)
    available=[k for k in owned if k["revoked_at"] is None]
    with b:
        with st.container(border=True):
            section("Revoke a signing key")
            if not available: st.caption("No active keys.")
            else:
                choices={k["signer_id"]:k["fingerprint"][:16]+"…" for k in available}
                with st.form("revoke_v6",clear_on_submit=True):
                    sid=st.selectbox("My active key",list(choices),format_func=lambda x:choices[x])
                    pw=st.text_input("Confirm account password",type="password",max_chars=256)
                    confirm=st.checkbox("I understand this rejects past and future signatures from this key in SignSecure.")
                    revoke=st.form_submit_button("Revoke permanently")
                if revoke:
                    if not confirm: st.error("Confirm revocation first.")
                    else:
                        try: service.revoke(token,sid,pw); st.rerun()
                        except Exception as exc: notice_error(exc)
    if owned:
        st.dataframe([{"Fingerprint":k["fingerprint"],"Status":"Revoked" if k["revoked_at"] else "Active",
                       "Created":format_time(k["registered_at"])} for k in owned],hide_index=True,use_container_width=True)
    st.caption("The signing key is encrypted at rest; a lost passphrase cannot be recovered. Create a new key if needed.")

def activity(service,token):
    heading("My activity","Your account's security and signing events.")
    if service.audit_integrity(token):
        st.success("Local security-event chain integrity check passed.")
    else:
        st.error("Security-event chain integrity check failed. Contact the local administrator.")
    rows=service.activity(token)
    if rows:
        st.dataframe([{"Time":datetime.fromtimestamp(r["timestamp"],timezone.utc).astimezone().strftime("%d %b %Y %I:%M %p"),
                       "Action":r["action"],"Result":r["outcome"]} for r in rows],hide_index=True,use_container_width=True)
    else: st.caption("No events recorded.")
    st.caption("Logs are keyed and hash-linked, but not externally anchored; a privileged host administrator could rewrite or truncate them.")

def settings(service,token,user):
    heading("Account settings","Manage your personal login credentials.")
    st.write("Username:",user["username"])
    st.write("Display name:",user["display_name"])
    st.write("Email:",user["email"] or "Not provided (migrated account)")
    st.caption("Use a unique, strong password. Your legal identity has not been verified.")
    with st.container(border=True):
        section("Change password")
        with st.form("change_password_v6",clear_on_submit=True):
            old=st.text_input("Current password",type="password",max_chars=256)
            new=st.text_input("New password (12+ characters)",type="password",max_chars=256)
            repeat=st.text_input("Confirm new password",type="password",max_chars=256)
            update=st.form_submit_button("Change password and log out all sessions",type="primary")
        if update:
            try:
                if new!=repeat: raise ValueError("Passwords do not match.")
                service.change_password(token,old,new)
                st.session_state.clear()
                st.session_state["public_page"]="login"
                st.rerun()
            except Exception as exc: notice_error(exc)

def forced_change(service,token,user):
    st.warning("Your temporary password must be replaced before using your account.")
    settings(service,token,user)
    if st.button("Log out"):
        service.logout(token)
        st.session_state.clear()
        st.rerun()
