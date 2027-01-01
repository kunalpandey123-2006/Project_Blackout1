"""PROJECT BLACKOUT — Main Streamlit Application Entrypoint.

Hackathon: INCURSION 2027 | Track: Firewall Zero | PS Code: FZ-3
Cross-Dataset Re-identification Risk Detection and Mitigation Platform.
"""

from __future__ import annotations

import streamlit as st

st.set_page_config(
    page_title="PROJECT BLACKOUT | Privacy Risk Copilot",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

from config import HACKATHON, PROJECT_NAME, PS_CODE, TRACK
from dashboard import (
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
    risk_badge_html,
)

PAGES = {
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
    ensure_session_state()
    if "ui_theme" not in st.session_state:
        st.session_state.ui_theme = "Cyber Purple"
    inject_cyber_css(st.session_state.ui_theme)

    with st.sidebar:
        st.markdown(
            f"""
            <div style="padding:10px 6px 14px 6px; border-bottom:1px solid #1E2542; margin-bottom:12px;">
                <div style="font-size:1.18rem; font-weight:800; letter-spacing:0.06em; color:#F8FAFC;">
                    {PROJECT_NAME}
                </div>
                <div style="font-size:0.76rem; color:#94A3B8; margin-top:2px;">
                    {HACKATHON} · {TRACK} · {PS_CODE}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        selected_page = st.radio("NAVIGATION", list(PAGES.keys()), label_visibility="collapsed")

        st.markdown("<hr style='border-color:#1E2542; margin:12px 0;'>", unsafe_allow_html=True)
        chosen_theme = st.selectbox(
            "THEME ACCENT",
            ["Cyber Purple", "Emerald Grid"],
            index=0 if st.session_state.ui_theme == "Cyber Purple" else 1,
            help="Switch between the default Cyber Purple palette and the Emerald Grid security style.",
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

        st.markdown("<hr style='border-color:#1E2542; margin:12px 0;'>", unsafe_allow_html=True)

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

        st.markdown("<hr style='border-color:#1E2542; margin:14px 0;'>", unsafe_allow_html=True)
        st.caption("Synthetic-only privacy sandbox. Never attempts real-individual identification.")

    PAGES[selected_page].render()


if __name__ == "__main__":
    main()
