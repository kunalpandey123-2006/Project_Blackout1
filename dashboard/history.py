"""Assessment History dashboard page backed by SQLite."""

from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard.ui_helpers import render_kpi_card, render_page_banner, style_plotly_fig
from modules.history_manager import delete_assessment, get_assessment, list_assessments


def render() -> None:
    render_page_banner(
        "ASSESSMENT HISTORY // SQLITE AUDIT REPOSITORY",
        "Inspect past assessments, compare risk trends across runs, and review historical mitigation outcomes.",
    )

    hist_df = list_assessments()
    if hist_df.empty:
        st.info("No assessments stored in SQLite history yet. Generate datasets, re-scan posture, or apply mitigation to save an assessment.")
        return

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Saved Assessments", str(len(hist_df)), "Stored in SQLite DB", "#8B5CF6")
    with c2:
        latest_orig = float(hist_df.iloc[0]["orig_risk_score"])
        render_kpi_card("Latest Baseline Risk", f"{latest_orig}", str(hist_df.iloc[0]["orig_classification"]), "#EF4444")
    with c3:
        mit_runs = hist_df.dropna(subset=["mitigated_risk_score"])
        if not mit_runs.empty:
            best_red = float(mit_runs["risk_reduction_pct"].max())
            render_kpi_card("Best Risk Reduction", f"{best_red}%", "Peak mitigation run", "#10B981")
        else:
            render_kpi_card("Best Risk Reduction", "N/A", "No mitigated run yet", "#64748B")
    with c4:
        if not mit_runs.empty and mit_runs["utility_retention_pct"].notna().any():
            avg_util = round(float(mit_runs["utility_retention_pct"].mean()), 2)
            render_kpi_card("Avg Utility Retention", f"{avg_util}%", "Across mitigated runs", "#3B82F6")
        else:
            render_kpi_card("Avg Utility Retention", "N/A", "No utility score yet", "#64748B")

    st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)

    # Trend chart over time (chronological)
    chron = hist_df.sort_values("id")
    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=chron["created_at"],
            y=chron["orig_risk_score"],
            mode="lines+markers",
            name="Original Risk Score",
            line=dict(color="#EF4444", width=2.5),
        )
    )
    if chron["mitigated_risk_score"].notna().any():
        fig.add_trace(
            go.Scatter(
                x=chron["created_at"],
                y=chron["mitigated_risk_score"],
                mode="lines+markers",
                name="Mitigated Risk Score",
                line=dict(color="#10B981", width=2.5),
            )
        )
    fig.update_yaxes(title_text="Risk Score (0-100)", range=[0, 105])
    st.plotly_chart(style_plotly_fig(fig, "Historical Privacy Risk Trajectory"), width="stretch")

    st.markdown("### Saved Assessment Runs")
    display_cols = [
        "id",
        "created_at",
        "assessment_name",
        "total_records",
        "k_threshold",
        "orig_risk_score",
        "orig_classification",
        "mitigated_risk_score",
        "mitigated_classification",
        "risk_reduction_pct",
        "utility_retention_pct",
    ]
    st.dataframe(hist_df[display_cols], width="stretch", hide_index=True)

    st.markdown("### Inspect or Manage Assessment Snapshot")
    sel_id = st.selectbox(
        "Select Assessment ID",
        hist_df["id"].tolist(),
        format_func=lambda i: f"#{i} — {hist_df.loc[hist_df['id'] == i, 'assessment_name'].values[0]} ({hist_df.loc[hist_df['id'] == i, 'created_at'].values[0]})",
    )
    detail = get_assessment(int(sel_id))
    if detail:
        d1, d2 = st.columns([1.3, 1.0])
        with d1:
            st.markdown("**Datasets Included**")
            st.json(detail["datasets"])
            if detail["mitigation_config"]:
                st.markdown("**Mitigation Configuration**")
                st.json(detail["mitigation_config"])
        with d2:
            st.markdown("**Dataset-Level Risk Snapshot**")
            orig_ds = detail["summary"].get("orig_datasets", [])
            if orig_ds:
                st.caption("Original Baseline")
                st.dataframe(pd.DataFrame(orig_ds), width="stretch", hide_index=True)
            mit_ds = detail["summary"].get("mit_datasets", [])
            if mit_ds:
                st.caption("Post-Mitigation")
                st.dataframe(pd.DataFrame(mit_ds), width="stretch", hide_index=True)

        if st.button(f"Delete Assessment #{sel_id}", type="secondary"):
            delete_assessment(int(sel_id))
            st.toast(f"Deleted assessment #{sel_id}")
            st.rerun()
