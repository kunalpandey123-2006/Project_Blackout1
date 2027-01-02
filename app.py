"""PROJECT BLACKOUT — Main Streamlit Application Entrypoint.

Hackathon: INCURSION 2027 | Track: Firewall Zero | PS Code: FZ-3
Cross-Dataset Re-identification Risk Detection and Mitigation Platform.
Secured with Supabase Authentication, RBAC (USER / ADMIN), and PostgreSQL RLS.
"""

from __future__ import annotations

import html

import streamlit as st

st.set_page_config(
    page_title="PROJECT BLACKOUT | Detect. Analyse. Protect.",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

from config import HACKATHON, PROJECT_NAME, PS_CODE, TRACK
from dashboard import (
    admin_panel,
    auth_ui,
    chatbot_home,
    comparison,
    datasets,
    guided_workflow,
    history,
    linkage,
    mitigation,
    overview,
    pii_analysis,
    reports,
    risk_analysis,
)
from dashboard.ui_helpers import (
    ensure_session_state,
    get_workflow_progress,
    inject_cyber_css,
    perform_logout,
    risk_badge_html,
)

BASE_PAGES = {
    "Blackout Copilot": chatbot_home,
    "Home / Overview": overview,
    "Guided Assessment": guided_workflow,
    "Dataset Management": datasets,
    "PII Detection": pii_analysis,
    "Cross-Dataset Linkage": linkage,
    "Privacy Risk Analysis": risk_analysis,
    "Mitigation Centre": mitigation,
    "Before & After Comparison": comparison,
    "Reports": reports,
    "Assessment History": history,
}


def main() -> None:
    # Enforce authentication before exposing any workspace page or data
    user = st.session_state.get("auth_user")
    if not user or not st.session_state.get("auth_access_token") or not user.get("is_active", False):
        auth_ui.render_auth_gate()
        return

    ensure_session_state()
    if "ui_theme" not in st.session_state:
        st.session_state.ui_theme = "Cyber Cyan"
    inject_cyber_css(st.session_state.ui_theme)

    is_admin = str(user.get("role", "user")).lower() == "admin" and bool(user.get("is_active", False))
    pages = dict(BASE_PAGES)
    if is_admin:
        pages["Admin Dashboard"] = admin_panel

    page_names = list(pages.keys())
    nav_target = st.session_state.pop("nav_target", None)
    if nav_target in page_names:
        st.session_state["pb_nav_radio"] = nav_target
    elif st.session_state.get("pb_nav_radio") not in page_names:
        st.session_state["pb_nav_radio"] = page_names[0]

    with st.sidebar:
        role_color = "#06B6D4" if is_admin else "#10B981"
        role_label = "ADMIN" if is_admin else "USER"
        st.markdown(
            f"""
            <div style="padding:10px 6px 12px 6px; border-bottom:1px solid #1B2E4E; margin-bottom:10px;">
                <div style="font-size:1.18rem; font-weight:800; letter-spacing:0.06em; color:#F8FAFC;">
                    {PROJECT_NAME}
                </div>
                <div style="font-size:0.74rem; color:#67E8F9; letter-spacing:0.08em; margin-top:2px;">
                    Detect. Analyse. Protect.
                </div>
                <div style="font-size:0.71rem; color:#94A3B8; margin-top:2px;">
                    {HACKATHON} · {TRACK} · {PS_CODE}
                </div>
            </div>
            <div style="padding:8px 10px; border-radius:10px; background:rgba(11,19,40,0.88); border:1px solid #1B2E4E; margin-bottom:12px;">
                <div style="display:flex; justify-content:space-between; align-items:center; gap:6px;">
                    <span style="font-size:0.86rem; font-weight:700; color:#F8FAFC; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">
                        {html.escape(str(user.get('full_name', 'User')))}
                    </span>
                    <span style="font-size:0.65rem; font-weight:800; color:{role_color}; border:1px solid {role_color}; border-radius:999px; padding:1px 7px;">
                        {role_label}
                    </span>
                </div>
                <div style="font-size:0.73rem; color:#94A3B8; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">
                    {html.escape(str(user.get('email', '')))}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        selected_page = st.radio(
            "NAVIGATION",
            page_names,
            key="pb_nav_radio",
            label_visibility="collapsed",
        )

        st.markdown("<hr style='border-color:#1B2E4E; margin:12px 0;'>", unsafe_allow_html=True)
        theme_opts = ["Cyber Cyan", "Cyber Purple", "Emerald Grid"]
        cur_theme = st.session_state.ui_theme if st.session_state.ui_theme in theme_opts else "Cyber Cyan"
        chosen_theme = st.selectbox(
            "THEME ACCENT",
            theme_opts,
            index=theme_opts.index(cur_theme),
            help="Switch between Cyber Cyan (default), Cyber Purple, and Emerald Grid.",
        )
        if chosen_theme != st.session_state.ui_theme:
            st.session_state.ui_theme = chosen_theme
            st.rerun()

        ui_mode = st.radio(
            "EXPERIENCE MODE",
            ["Simple Mode (Guided)", "Advanced Mode (Analyst)"],
            index=0 if st.session_state.get("ui_mode", "Simple Mode (Guided)").startswith("Simple") else 1,
            help="Simple Mode emphasizes plain-English explanations and defaults; Advanced Mode expands formula weights and granular overrides.",
        )
        st.session_state.ui_mode = ui_mode

        prog = get_workflow_progress()
        done_steps = sum(1 for v in prog.values() if v)
        st.caption(f"Guided Progress: **{done_steps} / {len(prog)} steps**")
        st.progress(done_steps / len(prog))

        st.markdown("<hr style='border-color:#1B2E4E; margin:12px 0;'>", unsafe_allow_html=True)

        risk = st.session_state.get("baseline_risk")
        mit_risk = st.session_state.get("mitigated_risk")
        if risk:
            st.markdown("**LIVE RISK TELEMETRY**")
            st.markdown(
                f"Baseline: **{risk['overall_risk_score']}** {risk_badge_html(risk['overall_classification'])}",
                unsafe_allow_html=True,
            )
            if mit_risk:
                st.markdown(
                    f"Mitigated: **{mit_risk['overall_risk_score']}** {risk_badge_html(mit_risk['overall_classification'])}",
                    unsafe_allow_html=True,
                )
            st.caption(
                f"Datasets: {risk['total_datasets']} · Records: {risk['total_records']:,} · Target k ≥ {risk['k_threshold']}"
            )

        st.markdown("<hr style='border-color:#1B2E4E; margin:12px 0;'>", unsafe_allow_html=True)
        if st.button("Logout", width="stretch", key="sidebar_logout_btn"):
            perform_logout()
            st.rerun()
        st.caption("Synthetic-only privacy sandbox. Never attempts real-individual identification.")

    pages[selected_page].render()


if __name__ == "__main__":
    main()
