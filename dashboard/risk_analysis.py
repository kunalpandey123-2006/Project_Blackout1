"""Privacy Risk Analysis dashboard page."""

from __future__ import annotations

import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from config import DEFAULT_K_THRESHOLD, DEFAULT_L_THRESHOLD, DEFAULT_QUASI_IDENTIFIERS
from dashboard.ui_helpers import (
    render_kpi_card,
    render_page_banner,
    risk_badge_html,
    run_baseline_pipeline,
    style_plotly_fig,
)


def render() -> None:
    render_page_banner(
        "PRIVACY RISK ANALYSIS // QUANTITATIVE SCORING & RECORD TELEMETRY",
        "Calculates k-anonymity, l-diversity, uniqueness %, linkage exposure, and explainable record-level risk scores (0-100).",
    )

    datasets = st.session_state.get("datasets", {})
    if not datasets:
        st.warning("Load datasets first in Dataset Management.")
        return

    with st.expander("Configurable Privacy Risk Formula & Thresholds", expanded=st.session_state.get("ui_mode", "").startswith("Advanced")):
        st.latex(r"\text{Risk}(i) = w_k R_k(i) + w_{\text{link}} R_{\text{link}}(i) + w_{\text{pii}} R_{\text{pii}}(i) + w_l R_l(i)")
        st.caption(
            "Tooltip: **k-anonymity** ensures every record shares its quasi-identifiers with at least *k* records. "
            "**l-diversity** ensures sensitive values inside each group have at least *l* distinct values."
        )
        c1, c2, c3, c4, c5, c6 = st.columns(6)
        k_t = c1.number_input(
            "Target k-Anonymity", min_value=2, max_value=25,
            value=int(st.session_state.get("k_threshold", DEFAULT_K_THRESHOLD)),
            help="Minimum group size required before a combination is considered protected.",
        )
        l_t = c2.number_input(
            "Target l-Diversity", min_value=1, max_value=10,
            value=int(st.session_state.get("l_threshold", DEFAULT_L_THRESHOLD)),
            help="Minimum distinct sensitive values inside each quasi-identifier cohort.",
        )
        cur_w = st.session_state.get("risk_weights", {})
        wk = c3.slider("Weight: k / Uniqueness", 0.0, 1.0, float(cur_w.get("uniqueness_k", 0.35)), 0.05)
        wl_link = c4.slider("Weight: Cross-Linkage", 0.0, 1.0, float(cur_w.get("cross_linkage", 0.35)), 0.05)
        wpii = c5.slider("Weight: Direct PII", 0.0, 1.0, float(cur_w.get("direct_pii", 0.20)), 0.05)
        wldiv = c6.slider("Weight: l-Diversity", 0.0, 1.0, float(cur_w.get("l_diversity", 0.10)), 0.05)

        qis = st.multiselect(
            "Active Quasi-Identifier Pool",
            DEFAULT_QUASI_IDENTIFIERS,
            default=st.session_state.get("selected_qis", DEFAULT_QUASI_IDENTIFIERS),
        )
        if st.button("Recalculate Privacy Risk Scores", type="primary"):
            st.session_state.k_threshold = int(k_t)
            st.session_state.l_threshold = int(l_t)
            st.session_state.risk_weights = {
                "uniqueness_k": wk,
                "cross_linkage": wl_link,
                "direct_pii": wpii,
                "l_diversity": wldiv,
            }
            st.session_state.selected_qis = qis or list(DEFAULT_QUASI_IDENTIFIERS)
            run_baseline_pipeline(save_history=True)
            st.toast("Privacy risk recalculated with updated configuration.")
            st.rerun()

    risk = st.session_state.get("baseline_risk")
    if not risk:
        return

    badge = risk_badge_html(risk["overall_classification"])
    st.markdown(f"**Overall Classification:** {badge}", unsafe_allow_html=True)
    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    m1, m2, m3, m4, m5 = st.columns(5)
    with m1:
        render_kpi_card("Composite Score", f"{risk['overall_risk_score']}", "Scale 0 (safe) – 100 (critical)", risk["overall_color"])
    with m2:
        render_kpi_card("Uniqueness %", f"{risk['overall_uniqueness_pct']}%", "Records with k = 1", "#EF4444")
    with m3:
        render_kpi_card("K-Anonymity", f"Min {risk['overall_min_k']} / Avg {risk['overall_avg_k']}", f"Target k ≥ {risk['k_threshold']}", "#3B82F6")
    with m4:
        render_kpi_card("l-Diversity", f"Min {risk['overall_min_l']} / Avg {risk['overall_avg_l']}", f"Target l ≥ {risk['l_threshold']}", "#8B5CF6")
    with m5:
        render_kpi_card("Vulnerable Rows", f"{risk['vulnerable_records']:,}", f"Out of {risk['total_records']:,}", "#F97316")

    st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)

    ds_df = risk["dataset_summary_df"]
    ch1, ch2 = st.columns(2)
    with ch1:
        fig_bar = px.bar(
            ds_df,
            x="Dataset",
            y=["Risk_Score", "Uniqueness_Pct", "K_Violations_Pct"],
            barmode="group",
            color_discrete_sequence=["#EF4444", "#8B5CF6", "#3B82F6"],
        )
        fig_bar.update_yaxes(title_text="Score / Percentage (%)", range=[0, 108])
        st.plotly_chart(style_plotly_fig(fig_bar, "Dataset-Level Risk Metrics Breakdown"), width="stretch")

    with ch2:
        k_df = risk["k_distribution_df"]
        fig_k = px.bar(
            k_df,
            x="Dataset",
            y="Records",
            color="K_Bucket",
            barmode="stack",
            color_discrete_map={
                "k = 1 (Unique)": "#EF4444",
                "k = 2-4 (High Risk)": "#F97316",
                "k = 5-9 (Moderate)": "#F59E0B",
                "k >= 10 (Strong)": "#10B981",
            },
        )
        st.plotly_chart(style_plotly_fig(fig_k, "Equivalence Class Size (k) Breakdown per Silo"), width="stretch")

    st.markdown("### Dataset-Level Privacy Metrics")
    st.dataframe(
        ds_df.drop(columns=["Risk_Color"]),
        width="stretch",
        hide_index=True,
    )

    st.markdown("### Record-Level Risk & Explainability Inspector")
    rec_tables = risk["record_risk_tables"]
    sel_ds = st.selectbox("Select Dataset to Inspect Vulnerable Records", list(rec_tables.keys()))
    rec_df = rec_tables[sel_ds]

    f1, f2 = st.columns([1.2, 2.0])
    level_filter = f1.multiselect("Filter Risk Level", ["Critical", "High", "Medium", "Low"], default=["Critical", "High"])
    top_n = f2.slider("Rows to Display", min_value=15, max_value=250, value=50, step=15)

    filtered_rec = rec_df[rec_df["Risk_Level"].isin(level_filter)].sort_values("Risk_Score", ascending=False).head(top_n)
    st.dataframe(filtered_rec, width="stretch", hide_index=True)

    # Record risk histogram
    fig_hist = go.Figure(
        data=[go.Histogram(x=rec_df["Risk_Score"], nbinsx=20, marker_color="#8B5CF6", opacity=0.88)]
    )
    fig_hist.update_xaxes(title_text="Record Risk Score (0-100)")
    fig_hist.update_yaxes(title_text="Record Count")
    st.plotly_chart(style_plotly_fig(fig_hist, f"Record Risk Score Distribution — {sel_ds}", height=300), width="stretch")
