"""Before & After Comparison + Data Utility Analysis dashboard page."""

from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard.ui_helpers import (
    render_kpi_card,
    render_page_banner,
    risk_badge_html,
    style_plotly_fig,
)


def render() -> None:
    render_page_banner(
        "BEFORE & AFTER COMPARISON // RISK REDUCTION & UTILITY RETENTION",
        "Verifies privacy risk drop alongside analytical utility preservation across age, spend, income, and category distributions.",
    )

    orig_risk = st.session_state.get("baseline_risk")
    mit_risk = st.session_state.get("mitigated_risk")
    utility = st.session_state.get("utility_results")

    if not orig_risk:
        st.warning("Run a baseline assessment first in Dataset Management.")
        return
    if not mit_risk or not utility:
        st.info("No mitigation run yet. Visit **Mitigation Centre** and apply privacy transformations first.")
        return

    o_score = float(orig_risk["overall_risk_score"])
    m_score = float(mit_risk["overall_risk_score"])
    risk_reduction_pct = round(100.0 * (o_score - m_score) / max(o_score, 0.01), 2) if o_score > 0 else 0.0

    st.markdown(
        f"**Before:** {risk_badge_html(orig_risk['overall_classification'])} &nbsp; ➔ &nbsp; "
        f"**After:** {risk_badge_html(mit_risk['overall_classification'])}",
        unsafe_allow_html=True,
    )
    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    k1, k2, k3, k4, k5 = st.columns(5)
    with k1:
        render_kpi_card("Risk Reduction", f"{risk_reduction_pct}%", f"{o_score} → {m_score}", "#10B981")
    with k2:
        render_kpi_card("Uniqueness Drop", f"{orig_risk['overall_uniqueness_pct']}% → {mit_risk['overall_uniqueness_pct']}%", "k = 1 unique share", "#3B82F6")
    with k3:
        render_kpi_card("K-Anonymity Gain", f"Min {orig_risk['overall_min_k']} → {mit_risk['overall_min_k']}", f"Avg {orig_risk['overall_avg_k']} → {mit_risk['overall_avg_k']}", "#8B5CF6")
    with k4:
        render_kpi_card("Linkage Drop", f"{orig_risk['overall_linkage_rate']}% → {mit_risk['overall_linkage_rate']}%", "Narrow cross-silo match rate", "#06B6D4")
    with k5:
        render_kpi_card("Utility Retention", f"{utility['overall_utility_retention_pct']}%", f"Rows kept: {utility['record_retention_pct']}%", "#A855F7")

    st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)

    # Comparison Metrics Table
    comp_df = pd.DataFrame(
        [
            {"Privacy Metric": "Overall Risk Score (0-100)", "Original": o_score, "Mitigated": m_score, "Delta": round(m_score - o_score, 2)},
            {"Privacy Metric": "Uniqueness Percentage (k=1)", "Original": orig_risk["overall_uniqueness_pct"], "Mitigated": mit_risk["overall_uniqueness_pct"], "Delta": round(mit_risk["overall_uniqueness_pct"] - orig_risk["overall_uniqueness_pct"], 2)},
            {"Privacy Metric": "Minimum k-Anonymity", "Original": orig_risk["overall_min_k"], "Mitigated": mit_risk["overall_min_k"], "Delta": mit_risk["overall_min_k"] - orig_risk["overall_min_k"]},
            {"Privacy Metric": "Average k-Anonymity", "Original": orig_risk["overall_avg_k"], "Mitigated": mit_risk["overall_avg_k"], "Delta": round(mit_risk["overall_avg_k"] - orig_risk["overall_avg_k"], 2)},
            {"Privacy Metric": "Narrow Linkage Match Rate (%)", "Original": orig_risk["overall_linkage_rate"], "Mitigated": mit_risk["overall_linkage_rate"], "Delta": round(mit_risk["overall_linkage_rate"] - orig_risk["overall_linkage_rate"], 2)},
            {"Privacy Metric": "Vulnerable Records", "Original": orig_risk["vulnerable_records"], "Mitigated": mit_risk["vulnerable_records"], "Delta": mit_risk["vulnerable_records"] - orig_risk["vulnerable_records"]},
        ]
    )

    ch1, ch2 = st.columns([1.15, 1.0])
    with ch1:
        metrics_plot = ["Overall Risk Score", "Uniqueness %", "Linkage Rate %"]
        orig_vals = [o_score, orig_risk["overall_uniqueness_pct"], orig_risk["overall_linkage_rate"]]
        mit_vals = [m_score, mit_risk["overall_uniqueness_pct"], mit_risk["overall_linkage_rate"]]
        fig_c = go.Figure(
            data=[
                go.Bar(name="Original Baseline", x=metrics_plot, y=orig_vals, marker_color="#EF4444", text=orig_vals, textposition="outside"),
                go.Bar(name="After Mitigation", x=metrics_plot, y=mit_vals, marker_color="#10B981", text=mit_vals, textposition="outside"),
            ]
        )
        fig_c.update_layout(barmode="group", yaxis_range=[0, 112])
        st.plotly_chart(style_plotly_fig(fig_c, "Before vs. After Privacy Exposure Reduction"), width="stretch")

    with ch2:
        # Dataset-wise Before vs After Risk
        ds_o = orig_risk["dataset_summary_df"][["Dataset", "Risk_Score"]].rename(columns={"Risk_Score": "Original"})
        ds_m = mit_risk["dataset_summary_df"][["Dataset", "Risk_Score"]].rename(columns={"Risk_Score": "Mitigated"})
        merged_ds = ds_o.merge(ds_m, on="Dataset", how="outer")
        fig_ds = go.Figure(
            data=[
                go.Bar(name="Original Risk", x=merged_ds["Dataset"], y=merged_ds["Original"], marker_color="#F97316", text=merged_ds["Original"], textposition="outside"),
                go.Bar(name="Mitigated Risk", x=merged_ds["Dataset"], y=merged_ds["Mitigated"], marker_color="#3B82F6", text=merged_ds["Mitigated"], textposition="outside"),
            ]
        )
        fig_ds.update_layout(barmode="group", yaxis_range=[0, 112])
        st.plotly_chart(style_plotly_fig(fig_ds, "Dataset-Wise Risk Score Comparison"), width="stretch")

    st.markdown("### Privacy Metric Delta Summary")
    st.dataframe(comp_df, width="stretch", hide_index=True)

    # --- Data Utility Analysis ---
    st.markdown("### Data Utility Analysis (Analytical Retention)")
    u1, u2, u3, u4 = st.columns(4)
    age_m = utility["age_metrics"]
    txn_m = utility["transaction_amount_metrics"]
    inc_m = utility["income_distribution"]

    with u1:
        if age_m.get("available"):
            render_kpi_card(
                "Average Age",
                f"{age_m['original_mean']} → {age_m['mitigated_mean']}",
                f"Retention: {age_m['retention_pct']}% (Δ {age_m['abs_diff']:+.2f} yrs)",
                "#3B82F6",
            )
        else:
            render_kpi_card("Average Age", "N/A", "No age column", "#64748B")

    with u2:
        if txn_m.get("available"):
            render_kpi_card(
                "Avg Transaction Amount",
                f"{txn_m['original_mean']:,.1f} → {txn_m['mitigated_mean']:,.1f}",
                f"Retention: {txn_m['retention_pct']}% (Δ {txn_m['abs_diff']:+.2f})",
                "#8B5CF6",
            )
        else:
            render_kpi_card("Avg Transaction Amount", "N/A", "No transaction amount column", "#64748B")

    with u3:
        if inc_m.get("available"):
            render_kpi_card("Income Distribution", f"{inc_m['retention_pct']}%", "Distribution overlap fidelity", "#10B981")
        else:
            render_kpi_card("Income Distribution", "N/A", "No income column", "#64748B")

    with u4:
        render_kpi_card("Record Retention", f"{utility['record_retention_pct']}%", f"{utility['mitigated_rows']:,} / {utility['original_rows']:,} rows", "#06B6D4")

    st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)

    # Distribution Comparison Charts
    dist_charts = []
    if inc_m.get("available") and not inc_m["comparison_df"].empty:
        dist_charts.append(("Income Band Distribution", inc_m["comparison_df"], inc_m["retention_pct"]))
    for cat_label, cat_info in utility["category_distributions"].items():
        if not cat_info["comparison_df"].empty:
            dist_charts.append((f"{cat_label} Distribution", cat_info["comparison_df"], cat_info["retention_pct"]))

    if dist_charts:
        cols = st.columns(min(2, len(dist_charts)))
        for idx, (title, cdf, ret_pct) in enumerate(dist_charts):
            with cols[idx % len(cols)]:
                fig_d = go.Figure(
                    data=[
                        go.Bar(name="Original %", x=cdf["Category"], y=cdf["Original_Pct"], marker_color="#8B5CF6"),
                        go.Bar(name="Mitigated %", x=cdf["Category"], y=cdf["Mitigated_Pct"], marker_color="#06B6D4"),
                    ]
                )
                fig_d.update_layout(barmode="group")
                fig_d.update_yaxes(title_text="Share (%)")
                st.plotly_chart(style_plotly_fig(fig_d, f"{title} ({ret_pct}% Fidelity)", height=340), width="stretch")
