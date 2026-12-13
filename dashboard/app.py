"""CNDS dashboard entry point: sets up the page and the navigation between views."""

import streamlit as st

st.set_page_config(page_title="CNDS Command Centre", layout="wide", page_icon="🛡️")

pages = [
    st.Page("views/overview.py", title="Alerts overview", icon="📋", default=True),
    st.Page("views/alert_detail.py", title="Alert detail", icon="🔎", url_path="alert"),
    st.Page("views/analytics.py", title="Analytics", icon="📊"),
    st.Page("views/guardian.py", title="Guardian", icon="🚦", url_path="guardian"),
]
nav = st.navigation(pages)

try:
    import common
except ImportError:                           # imported as a package
    from dashboard import common

# Guardian state on every page, so a paused or blocking Guardian is never out of sight.
_g = common.fetch_guardian()
if _g is not None:
    if not _g["enabled"]:
        st.sidebar.caption("Guardian: off (GUARDIAN_ENABLED=false)")
    elif _g["paused"]:
        st.sidebar.warning("Guardian PAUSED: no auto-blocks")
    else:
        st.sidebar.success(f"Guardian active · {len(_g['active_actions'])} block(s) in force")
nav.run()
