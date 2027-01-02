"""Home / Overview dashboard page for Project Blackout."""

from __future__ import annotations

import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from dashboard.ui_helpers import (
    perform_logout,
    render_kpi_card,
    render_page_banner,
    risk_badge_html,
    run_baseline_pipeline,
    style_plotly_fig,
)
from modules.auth_manager import fetch_user_analyses


def render() -> None:
    user = st.session_state.get("auth_user") or {}
    user_name = user.get("full_name", "Analyst")
    is_admin = str(user.get("role", "user")).lower() == "admin"

    render_page_banner(
        "BLACKOUT // SECURITY COMMAND OVERVIEW",
        f"Welcome back, {user_name} · Detect. Analyse. Protect. · {('ADMIN' if is_admin else 'USER')} Workspace",
    )

    # Personalized Account Summary Strip (RLS-scoped Supabase history)
    if user.get("id") and st.session_state.get("auth_access_token"):
        u_hist = fetch_user_analyses(
            st.session_state.get("auth_access_token", ""),
            st.session_state.get("auth_refresh_token", ""),
            str(user["id"]),
            limit=20,
        )
        completed_cnt = int((u_hist["analysis_status"] == "completed").sum()) if (not u_hist.empty and "analysis_status" in u_hist.columns) else 0
        ds_analysed_cnt = int(u_hist["dataset_count"].sum()) if (not u_hist.empty and "dataset_count" in u_hist.columns) else 0

        w1, w2, w3, w4, w5 = st.columns([2.2, 1.0, 1.0, 1.0, 0.8])
        with w1:
            st.markdown(
                f"**Signed in as:** `{user_name}` ({user.get('email', '')})  \n"
                f"Role: **`{'ADMIN' if is_admin else 'USER'}`** · Personal history protected by Supabase RLS."
            )
        w2.metric("Datasets Analysed", str(ds_analysed_cnt))
        w3.metric("Analyses Completed", str(completed_cnt))
        if w4.button("Upload CSV / Data", width="stretch", type="primary", key="ov_quick_upload"):
            st.session_state["nav_target"] = "Dataset Management"
            st.rerun()
        if w5.button("Logout", width="stretch", key="ov_logout_btn"):
            perform_logout()
            st.rerun()

        if not u_hist.empty:
            with st.expander(f"Recent Personal Analysis History ({min(len(u_hist), 5)} shown)", expanded=False):
                cols = [c for c in ["analysis_date", "dataset_name", "dataset_count", "risk_score", "mitigated_risk_score", "analysis_status"] if c in u_hist.columns]
                st.dataframe(u_hist[cols].head(5), width="stretch", hide_index=True)
        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    risk = st.session_state.get("baseline_risk")
    pii = st.session_state.get("baseline_pii")
    link = st.session_state.get("baseline_linkage")

    if not risk:
        st.warning("No datasets loaded yet. Visit Dataset Management to generate or upload datasets.")
        return

    # Top Action Strip
    col_info, col_btn = st.columns([4, 1])
    with col_info:
        badge = risk_badge_html(risk["overall_classification"])
        st.markdown(
            f"**Posture Status:** {badge} &nbsp;·&nbsp; Active Threshold: `k ≥ {risk['k_threshold']}`, `l ≥ {risk['l_threshold']}` "
            f"&nbsp;·&nbsp; Direct PII Columns Unmasked: `{pii['direct_pii_columns'] if pii else 0}`",
            unsafe_allow_html=True,
        )
    with col_btn:
        if st.button("Re-Scan Posture", width="stretch", type="primary"):
            run_baseline_pipeline(save_history=True)
            st.toast("Baseline scan updated and saved to Assessment History.")
            st.rerun()

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    # 6 Core KPI Cards
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    with c1:
        render_kpi_card("Total Datasets", f"{risk['total_datasets']}", "Connected silos", "#3B82F6")
    with c2:
        render_kpi_card("Total Records", f"{risk['total_records']:,}", "Synthetic records", "#8B5CF6")
    with c3:
        render_kpi_card(
            "Vulnerable Records",
            f"{risk['vulnerable_records']:,}",
            f"{round(100.0 * risk['vulnerable_records'] / max(risk['total_records'], 1), 1)}% exposed",
            "#EF4444",
        )
    with c4:
        render_kpi_card(
            "Overall Risk Score",
            f"{risk['overall_risk_score']} / 100",
            risk["overall_classification"],
            risk["overall_color"],
        )
    with c5:
        render_kpi_card(
            "Unique Records (k=1)",
            f"{risk['overall_uniqueness_pct']}%",
            f"Min k = {risk['overall_min_k']} | Avg k = {risk['overall_avg_k']}",
            "#F59E0B",
        )
    with c6:
        render_kpi_card(
            "Linkage Match Rate",
            f"{risk['overall_linkage_rate']}%",
            f"1:1 Unique = {risk['overall_unique_link_rate']}%",
            "#06B6D4",
        )

    st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)

    # Row 1 Charts: K-Anonymity Distribution + Risk Distribution
    ch1, ch2 = st.columns(2)
    with ch1:
        k_df = risk["k_distribution_df"]
        fig_k = px.bar(
            k_df,
            x="K_Bucket",
            y="Records",
            color="Dataset",
            barmode="group",
            color_discrete_sequence=["#8B5CF6", "#3B82F6", "#06B6D4", "#10B981"],
        )
        st.plotly_chart(style_plotly_fig(fig_k, "K-Anonymity Equivalence Class Distribution"), width="stretch")

    with ch2:
        r_df = risk["risk_distribution_df"]
        color_map = {"Low": "#10B981", "Medium": "#F59E0B", "High": "#F97316", "Critical": "#EF4444"}
        fig_r = px.pie(
            r_df,
            names="Risk_Level",
            values="Records",
            hole=0.52,
            color="Risk_Level",
            color_discrete_map=color_map,
        )
        fig_r.update_traces(textinfo="label+percent", textfont_color="#F8FAFC")
        st.plotly_chart(style_plotly_fig(fig_r, "Record-Level Risk Classification Breakdown"), width="stretch")

    # Row 2 Charts: Dataset-wise Risk Comparison + Cross-Dataset Linkage Summary
    ch3, ch4 = st.columns(2)
    with ch3:
        ds_df = risk["dataset_summary_df"]
        fig_ds = go.Figure()
        fig_ds.add_trace(
            go.Bar(
                name="Composite Risk Score",
                x=ds_df["Dataset"],
                y=ds_df["Risk_Score"],
                marker_color=[c for c in ds_df["Risk_Color"]],
                text=ds_df["Risk_Score"],
                textposition="outside",
            )
        )
        fig_ds.add_trace(
            go.Bar(
                name="Uniqueness % (k=1)",
                x=ds_df["Dataset"],
                y=ds_df["Uniqueness_Pct"],
                marker_color="#3B82F6",
                text=ds_df["Uniqueness_Pct"],
                textposition="outside",
            )
        )
        fig_ds.update_layout(barmode="group", yaxis_range=[0, 112])
        st.plotly_chart(style_plotly_fig(fig_ds, "Dataset-Wise Risk & Uniqueness Comparison"), width="stretch")

    with ch4:
        pair_df = link["pairwise_df"] if link else None
        if pair_df is not None and not pair_df.empty:
            top_pairs = pair_df.drop_duplicates(subset=["Dataset_Pair"]).copy()
            fig_l = px.bar(
                top_pairs,
                x="Dataset_Pair",
                y=["Linkage_Match_Rate_Pct", "Unique_Match_Rate_Pct"],
                barmode="group",
                color_discrete_sequence=["#8B5CF6", "#EF4444"],
            )
            fig_l.update_yaxes(title_text="Match Rate (%)", range=[0, 108])
            st.plotly_chart(style_plotly_fig(fig_l, "Cross-Dataset Linkage Exposure by Silo Pair"), width="stretch")
        else:
            st.info("Load at least 2 datasets with shared quasi-identifiers to plot cross-silo linkage.")

    # Dataset Summary Table
    st.markdown("### Active Silo Security Telemetry")
    display_cols = [
        "Dataset",
        "Records",
        "Active_QIs",
        "Uniqueness_Pct",
        "Min_K",
        "Avg_K",
        "Min_L",
        "Linkage_Rate_Pct",
        "Direct_PII_Rate_Pct",
        "Vulnerable_Records",
        "Risk_Score",
        "Risk_Classification",
    ]
    st.dataframe(risk["dataset_summary_df"][display_cols], width="stretch", hide_index=True)

    # Post-mitigation quick banner if already mitigated
    mit_risk = st.session_state.get("mitigated_risk")
    if mit_risk:
        o_s = risk["overall_risk_score"]
        m_s = mit_risk["overall_risk_score"]
        red = round(100.0 * (o_s - m_s) / max(o_s, 0.01), 2) if o_s > 0 else 0.0
        st.success(
            f"Mitigation applied in this session: Overall Risk dropped from **{o_s} ({risk['overall_classification']})** "
            f"to **{m_s} ({mit_risk['overall_classification']})** — a **{red}% reduction**. Open *Before & After Comparison* for full details."
        )
