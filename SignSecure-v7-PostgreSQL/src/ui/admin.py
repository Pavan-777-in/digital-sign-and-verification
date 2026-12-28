"""Super Admin portal — no operations to retrieve user documents or signing secrets."""
from datetime import datetime, timezone
from html import escape
import csv
import io
import streamlit as st
from src.ui.common import heading,section,metric
from src.ui.portal import notice_error,settings

def time_label(value):
    return datetime.fromtimestamp(value,timezone.utc).astimezone().strftime("%d %b %Y %H:%M") if isinstance(value,int) else value

def safe_csv(rows):
    output=io.StringIO()
    if not rows: return ""
    writer=csv.DictWriter(output,fieldnames=list(rows[0]))
    writer.writeheader()
    for row in rows:
        writer.writerow({k:("'"+v if isinstance(v,str) and (v.lstrip().startswith(("=","+","-","@")) or v.startswith(("\t","\r","\n"))) else v) for k,v in row.items()})
    return output.getvalue()

def table(rows,name,export=True):
    if not rows: st.info("No records found."); return
    visible=[{k:time_label(v) if k in ("timestamp","created_at","revoked_at","registered_at") else v for k,v in r.items()} for r in rows]
    st.dataframe(visible,hide_index=True,use_container_width=True)
    if export:
        st.download_button("Export metadata CSV",safe_csv(visible),file_name=name+".csv",mime="text/csv",key="csv_"+name)
    st.caption("Showing up to the latest 5,000 records.")

def workspace(service,token,user):
    with st.sidebar:
        st.markdown('<div class="ss-brand"><div class="ss-brand-mark">S</div><div><strong>Sign<span>Secure</span></strong><small>ADMIN CONSOLE</small></div></div>',unsafe_allow_html=True)
        st.markdown(f'<div class="ss-sidebar-foot"><span class="ss-live-dot"></span>{escape(user["display_name"])}<small>Super Admin · {escape(user["username"])}</small></div>',unsafe_allow_html=True)
        page=st.radio("Administration",["Dashboard","Account approvals","User management","Create user","Document registry","Signing keys","Verify document","Verification logs","Audit history","Security alerts","Security settings","My account"],label_visibility="collapsed")
        if st.button("Logout",use_container_width=True):
            service.logout(token); st.session_state.clear(); st.rerun()
    try:
        if page=="Dashboard": dashboard(service,token)
        elif page=="Account approvals": approvals(service,token)
        elif page=="User management": users(service,token)
        elif page=="Create user": create(service,token)
        elif page=="Document registry":
            heading("Document registry","System-wide metadata only. User PDFs and private keys are not available here.")
            table(service.admin_documents(token),"document_registry")
        elif page=="Signing keys": keys(service,token)
        elif page=="Verify document":
            from src.ui.portal import verify
            heading("Verify document","Check a signed PDF automatically.")
            verify(service,token)
        elif page=="Verification logs":
            heading("Verification logs","Public and signed-in verification results, including invalid documents.")
            table(service.admin_verifications(token),"verification_logs")
        elif page=="Audit history":
            heading("Audit history","Account changes, security events and signing activity.")
            if service.audit_integrity(token): st.success("Local security audit chain integrity check passed.")
            else: st.error("Security audit chain integrity check failed.")
            table(service.admin_events(token),"security_audit")
        elif page=="Security alerts":
            heading("Security alerts","Failed logins, rate limiting, invalid verification and revoked-key events.")
            if not service.audit_integrity(token): st.error("Security event integrity check failed.")
            table(service.admin_events(token,alerts_only=True),"security_alerts")
        elif page=="Security settings": policy(service,token)
        elif page=="My account": settings(service,token,user)
    except Exception as exc: notice_error(exc)

def dashboard(service,token):
    heading("Super Admin dashboard","Monitor accounts, document registrations and security events.")
    m=service.admin_dashboard(token)
    for labels in [[("Approved signers","approved"),("Pending approval","pending"),("Suspended signers","suspended")],
                   [("Signed documents","documents"),("Unrevoked keys","keys"),("Verification attempts","verifications")]]:
        cols=st.columns(3)
        for col,(label,key) in zip(cols,labels):
            with col: metric(label,m[key],"Live registry count")
    a,b,c=st.columns(3)
    with a: metric("Recent alerts",m["alerts"],"Last 24 hours","gold")
    with b: metric("Revoked keys",m["revoked_keys"],"Permanent revocations","blue")
    with c: metric("Rejected requests",m["rejected"],"Rejected registrations","blue")
    st.caption("Latest security activity")
    table(service.admin_events(token)[:10],"recent_activity",export=False)

def approvals(service,token):
    heading("Account approvals","Approve or reject registration requests after reviewing the applicant.")
    pending=[r for r in service.admin_users(token) if r["status"]=="pending"]
    table(pending,"pending_accounts",export=False)
    if not pending: return
    lookup={r["id"]:r["username"]+" — "+r["display_name"] for r in pending}
    with st.form("approval",clear_on_submit=True):
        uid=st.selectbox("Applicant",list(lookup),format_func=lambda x:lookup[x])
        decision=st.radio("Decision",["approved","rejected"],horizontal=True)
        password=st.text_input("Confirm your admin password",type="password",max_chars=256)
        go=st.form_submit_button("Apply decision",type="primary")
    if go:
        service.admin_set_status(token,uid,decision,password); st.rerun()

def users(service,token):
    heading("User management","Suspend or reactivate accounts, reopen rejected applications, or reset credentials.")
    rows=service.admin_users(token)
    table(rows,"user_registry")
    selectable=[r for r in rows if r["role"]=="signer" and r["status"]!="pending"]
    if not selectable: return
    lookup={r["id"]:r for r in selectable}
    uid=st.selectbox("Select signer",list(lookup),format_func=lambda x:lookup[x]["username"]+" · "+lookup[x]["status"])
    current=lookup[uid]["status"]
    target={"approved":"suspended","suspended":"approved","rejected":"pending"}[current]
    with st.form("status",clear_on_submit=True):
        st.caption("Suspension ends active sessions and makes that signer's documents unverifiable until reactivated.")
        password=st.text_input("Confirm admin password",type="password",max_chars=256)
        ok=st.form_submit_button({"suspended":"Suspend account","approved":"Reactivate account","pending":"Reopen application"}[target])
    if ok:
        service.admin_set_status(token,uid,target,password); st.rerun()
    if current=="approved":
        with st.form("reset",clear_on_submit=True):
            st.caption("Reset revokes existing sessions. The new temporary password must be changed on login.")
            pw=st.text_input("Confirm admin password",type="password",max_chars=256)
            confirm=st.checkbox("Confirm password reset for selected signer")
            reset=st.form_submit_button("Generate temporary password")
        if reset:
            if not confirm: st.error("Confirm the reset first.")
            else:
                temporary=service.admin_reset_password(token,uid,pw)
                st.success("Password reset. Share this temporary password privately, now.")
                st.code(temporary,language=None)
                st.warning("Shown once. This does not recover or change the user's signing-key passphrase.")

def create(service,token):
    heading("Create user","Create an approved signer with a generated temporary password.")
    with st.container(border=True):
        with st.form("create",clear_on_submit=True):
            name=st.text_input("Full name",max_chars=64)
            username=st.text_input("Username",max_chars=32)
            email=st.text_input("Email",max_chars=254)
            password=st.text_input("Confirm admin password",type="password",max_chars=256)
            go=st.form_submit_button("Create approved signer",type="primary")
        if go:
            temporary=service.admin_create_user(token,username,name,email,password)
            st.success("Account created and approved. Share the temporary password privately.")
            st.code(temporary,language=None)
            st.warning("Shown only once. The signer must change it on their first login.")

def keys(service,token):
    heading("Signing key registry","Monitor public fingerprints and revoke compromised keys. Private keys are never displayed.")
    rows=service.admin_keys(token)
    table(rows,"key_registry")
    choices={r["signer_id"]:r["username"]+" · "+r["fingerprint"][:20] for r in rows if r["revoked_at"] is None}
    if choices:
        with st.form("admin_revoke",clear_on_submit=True):
            sid=st.selectbox("Key to revoke",list(choices),format_func=lambda x:choices[x])
            password=st.text_input("Confirm admin password",type="password",max_chars=256)
            confirm=st.checkbox("I understand that this permanently rejects existing and future signatures for this key.")
            go=st.form_submit_button("Revoke signing key")
        if go:
            if not confirm: st.error("Confirm revocation first.")
            else: service.admin_revoke_key(token,sid,password); st.rerun()

def policy(service,token):
    heading("Security settings","Adjust limits within the approved security policy.")
    p=service.admin_policy(token)
    with st.form("policy_form",clear_on_submit=True):
        idle=st.number_input("Idle session timeout (minutes)",min_value=5,max_value=30,value=p["idle_minutes"],step=5)
        attempts=st.number_input("Maximum login attempts per username / 15 minutes",min_value=3,max_value=5,value=p["login_attempts"],step=1)
        password=st.text_input("Confirm admin password",type="password",max_chars=256)
        go=st.form_submit_button("Save policy",type="primary")
    if go:
        service.admin_update_policy(token,int(idle),int(attempts),password); st.success("Policy saved.")
    st.caption("Database: PostgreSQL")
    st.markdown("**Fixed safeguards**\n\n- Argon2id password hashing; 12-character minimum.\n- Eight-hour maximum session lifetime.\n- No MFA or authenticator codes.\n- First Super Admin is created from a trusted terminal.\n- No administrator document-content access.\n- Signing requires a separate encrypted-key passphrase.")
    st.warning("Password-only login is less resistant to credential theft. Keep this service local.")
