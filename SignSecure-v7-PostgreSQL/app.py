"""SignSecure V7 — localhost-only authenticated document workspace."""
import streamlit as st
from src.security.service import SecurityService, AccessDenied
from src.ui.common import apply_style
from src.ui import portal, admin

st.set_page_config(page_title="SignSecure | Secure document workspace", page_icon="🔏",
                   layout="wide", initial_sidebar_state="collapsed")
apply_style()
try:
    # Do not cache user credentials or identity in a shared application cache.
    service = SecurityService()
except Exception:
    st.error("PostgreSQL connection or security storage failed. Run configure_database.py and check the database service and master-key backup.")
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

if user is None:
    portal.public(service)
elif user["must_change"]:
    portal.forced_change(service, token, user)
elif user["role"] == "super_admin":
    admin.workspace(service,token,user)
else:
    portal.workspace(service, token, user)
