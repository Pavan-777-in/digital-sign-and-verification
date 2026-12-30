"""SignSecure V8 — authenticated document workspace."""
import streamlit as st
import os
import logging
import ssl
# Streamlit Cloud secrets remain server-side; do not expose them to widgets.
try:
    for name in ('SDS_DATABASE_URL','SDS_MASTER_KEY','SDS_SSL_ROOT_CERT','SDS_SSL_ROOT_CERT_PEM'):
        if name not in os.environ and name in st.secrets:
            os.environ[name]=str(st.secrets[name])
except FileNotFoundError:
    pass
from src.security.service import SecurityService, AccessDenied
from src.ui.common import apply_style
from src.ui import portal, admin

st.set_page_config(page_title="SignSecure | Secure document workspace", page_icon="🔏",
                   layout="wide", initial_sidebar_state="collapsed")
apply_style()
try:
    # Do not cache user credentials or identity in a shared application cache.
    @st.cache_resource
    def get_service():
        return SecurityService()
    service = get_service()
except Exception as exc:
    # Never display or log exception text: a driver error can include credentials.
    chain = exc
    tls_failed = False
    while chain is not None:
        if isinstance(chain, ssl.SSLCertVerificationError):
            tls_failed = True
            break
        chain = chain.__cause__ or chain.__context__
    reason = "TLS_CERTIFICATE" if tls_failed else (
        "MISSING_SERVER_SECRETS" if not (os.getenv("SDS_DATABASE_URL") and os.getenv("SDS_MASTER_KEY"))
        else "REGISTRY_CONNECTION_OR_KEY")
    logging.getLogger("signsecure.startup").error("Startup failed: %s (%s)", reason, type(exc).__name__)
    st.error("SignSecure is temporarily unavailable. The site administrator must finish server setup.")
    st.stop()

token = st.session_state.get("session_token")
user = None
if token:
    try:
        user = service.identity(token)
    except AccessDenied:
        st.session_state.clear()
        st.warning("Your session has ended. Please log in again.")
        token = None
    except Exception:
        st.error("The session could not be checked. Please try again shortly.")
        st.stop()

if user is None:
    portal.public(service)
elif user["must_change"]:
    portal.forced_change(service, token, user)
elif user["role"] == "super_admin":
    admin.workspace(service,token,user)
else:
    portal.workspace(service, token, user)
