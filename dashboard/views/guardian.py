"""Guardian control: pause/resume auto-blocking and lift active blocks by hand."""

import pandas as pd
import streamlit as st

try:
    import common
except ImportError:                           # imported as a package
    from dashboard import common

st.title("🚦 Guardian auto-response")

g = common.fetch_guardian()
if g is None:
    st.error("Could not read the Guardian status from the API (unreachable, or an API without /api/guardian).")
    st.stop()

# ── Status and switch ─────────────────────────────────────────────────────────
if not g["enabled"]:
    st.info("The Guardian is not running on this deployment (`GUARDIAN_ENABLED=false`). "
            "It can only be turned on in the API's `.env`, not from here.")
elif g["paused"]:
    st.warning(f"**Paused**: new alerts do not trigger blocks. Paused by {g['changed_by'] or '?'} "
               f"at {g['changed_at'] or '?'} UTC. Reason: {g['reason'] or '-'}")
    st.caption("Alerts that arrive while paused are skipped for good; resuming does not replay them.")
    confirm = st.checkbox("I want automatic blocking back on")
    if st.button("▶️ Resume Guardian", type="primary", disabled=not confirm):
        if common.guardian_post("/resume", role_hint="admin"):
            st.success("Guardian resumed.")
            st.rerun()
else:
    st.success(f"**Active**: blocks the source IP of `{g['min_severity']}` alerts from "
               f"{', '.join(g['alert_sources'])} for {g['block_minutes']} min (DNS block in AdGuard).")
    with st.form("pause"):
        reason = st.text_input("Reason (optional)", placeholder="e.g. red-team campaign, false-positive storm")
        if st.form_submit_button("⏸️ Pause Guardian", type="primary"):
            if common.guardian_post("/pause", {"reason": reason or None}):
                st.success("Guardian paused. Blocks already in force keep their expiry.")
                st.rerun()

with st.expander("Whitelist (never blocked)"):
    st.write(", ".join(g["whitelist"]) or "empty")

# ── Blocks in force ───────────────────────────────────────────────────────────
st.subheader(f"Blocks in force ({len(g['active_actions'])})")
if not g["active_actions"]:
    st.caption("None.")
for a in g["active_actions"]:
    c1, c2, c3, c4 = st.columns([2, 4, 3, 2])
    c1.markdown(f"**{a['src_ip']}**")
    c2.write(a["reason"] or "-")
    c3.write(f"until {a['expires_at'] or 'permanent'} UTC")
    if c4.button("🔓 Unblock now", key=f"undo-{a['id']}"):
        if common.guardian_post(f"/actions/{a['id']}/undo"):
            st.success(f"{a['src_ip']} unblocked.")
            st.rerun()

# ── History ───────────────────────────────────────────────────────────────────
st.subheader("Recent actions")
rows = common.fetch_guardian_actions(50)
if rows:
    st.dataframe(pd.DataFrame(rows)[["id", "created_at", "src_ip", "status", "reason", "alert_id",
                                     "expires_at", "resolved_at"]],
                 hide_index=True, width="stretch")
else:
    st.caption("No actions yet.")
