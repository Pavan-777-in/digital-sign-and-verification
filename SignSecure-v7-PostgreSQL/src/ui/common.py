"""Presentation helpers. No changes to signing algorithms or database schema."""
from html import escape
from pathlib import Path
import streamlit as st

NAV_KEY = "ss_navigation"


def navigate(page):
    # Called from a button callback before the next script rerun.
    st.session_state[NAV_KEY] = page


def apply_style():
    css = Path(__file__).with_name("theme.css").read_text(encoding="utf-8")
    st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)


def heading(title, description):
    st.markdown(
        f'<div class="ss-heading"><h1>{escape(title)}</h1>'
        f'<p>{escape(description)}</p></div>', unsafe_allow_html=True)


def section(title, description=None):
    st.markdown(f'<div class="ss-section-title">{escape(title)}</div>',
                unsafe_allow_html=True)
    if description:
        st.caption(description)


def metric(label, value, description, accent="teal"):
    accent = accent if accent in ("teal", "blue", "gold") else "teal"
    st.markdown(
        f'<div class="ss-metric ss-{accent}"><div class="ss-metric-label">{escape(label)}</div>'
        f'<div class="ss-metric-value">{escape(str(value))}</div>'
        f'<div class="ss-metric-note">{escape(description)}</div></div>',
        unsafe_allow_html=True)


def format_time(value):
    from datetime import datetime
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.astimezone().strftime("%d %b %Y, %I:%M %p")
    except (ValueError, TypeError):
        return str(value or "—")


