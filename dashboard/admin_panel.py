"""Admin Command Console for Project Blackout (strictly ADMIN role authorized)."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.ui_helpers import render_kpi_card, render_page_banner, style_plotly_fig
from modules.auth_manager import (
    admin_list_activity_logs,
    admin_list_all_analyses,
    admin_list_users,
    admin_set_user_access,
)


def render() -> None:
    user = st.session_state.get("auth_user") or {}
    access_token = st.session_state.get("auth_access_token", "")
    refresh_token = st.session_state.get("auth_refresh_token", "")

    # Hard authorization gate (also enforced server-side by PostgreSQL RLS)
    if str(user.get("role", "")).lower() != "admin" or not user.get("is_active", False):
        st.error("Access Denied: Administrator privileges are required to view this page.")
        return

    render_page_banner(
        "ADMIN CONSOLE // USER ACCESS & PLATFORM TELEMETRY",
        "Manage registered accounts, monitor total platform analyses, and review security activity logs (RLS-authorized).",
    )

    try:
        users_df = admin_list_users(access_token, refresh_token, user)
        analyses_df = admin_list_all_analyses(access_token, refresh_token, user)
        logs_df = admin_list_activity_logs(access_token, refresh_token, user)
    except Exception as exc:
        st.error(f"Could not load admin telemetry from Supabase: {exc}")
        return

    total_users = len(users_df)
    active_users = int(users_df["is_active"].sum()) if (not users_df.empty and "is_active" in users_df.columns) else 0
    total_analyses = len(analyses_df)
    avg_risk = round(float(analyses_df["risk_score"].mean()), 2) if (not analyses_df.empty and "risk_score" in analyses_df.columns) else 0.0

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Registered Users", str(total_users), f"{active_users} active accounts", "#06B6D4")
    with c2:
        render_kpi_card("Total Analyses", str(total_analyses), "Across all users", "#3B82F6")
    with c3:
        render_kpi_card("Avg Baseline Risk", f"{avg_risk}" if total_analyses else "N/A", "0–100 exposure scale", "#F59E0B")
    with c4:
        render_kpi_card("Activity Events", str(len(logs_df)), "Recent audit entries", "#10B981")

    st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)

    tab_users, tab_analyses, tab_logs = st.tabs(
        ["Registered Users & Access", "All Platform Analyses", "Activity Logs"]
    )

    with tab_users:
        if users_df.empty:
            st.info("No registered user profiles found.")
        else:
            show_cols = [c for c in ["full_name", "email", "role", "is_active", "created_at", "id"] if c in users_df.columns]
            st.dataframe(users_df[show_cols], width="stretch", hide_index=True)

            st.markdown("#### Manage User Access")
            st.caption("Suspending an account immediately blocks future sign-ins and revokes RLS data access. Admins cannot suspend themselves.")
            options = users_df.to_dict(orient="records")
            target = st.selectbox(
                "Select user account",
                options=options,
                format_func=lambda r: f"{r.get('full_name', '')} ({r.get('email', '')}) — {str(r.get('role', 'user')).upper()} · {'ACTIVE' if r.get('is_active') else 'SUSPENDED'}",
            )
            if target:
                tid = str(target["id"])
                currently_active = bool(target.get("is_active", True))
                b1, b2 = st.columns([1.2, 2.0])
                action_label = "Suspend Access" if currently_active else "Reactivate Access"
                if b1.button(action_label, type="primary" if not currently_active else "secondary", width="stretch"):
                    ok, msg = admin_set_user_access(access_token, refresh_token, user, tid, not currently_active)
                    if ok:
                        st.success(msg)
                        st.rerun()
                    else:
                        st.error(msg)

    with tab_analyses:
        if analyses_df.empty:
            st.info("No analyses have been recorded across users yet.")
        else:
            if "risk_classification" in analyses_df.columns:
                rc = analyses_df.groupby("risk_classification", as_index=False).size().rename(columns={"size": "Analyses"})
                fig = px.bar(
                    rc,
                    x="risk_classification",
                    y="Analyses",
                    color="risk_classification",
                    color_discrete_map={"Low": "#10B981", "Medium": "#F59E0B", "High": "#F97316", "Critical": "#EF4444"},
                )
                st.plotly_chart(style_plotly_fig(fig, "Analyses by Baseline Risk Classification", height=280), width="stretch")

            cols = [
                c
                for c in [
                    "analysis_date",
                    "user_name",
                    "email",
                    "dataset_name",
                    "total_records",
                    "risk_score",
                    "risk_classification",
                    "mitigated_risk_score",
                    "risk_reduction_pct",
                    "analysis_status",
                ]
                if c in analyses_df.columns
            ]
            st.dataframe(analyses_df[cols], width="stretch", hide_index=True)

    with tab_logs:
        if logs_df.empty:
            st.info("No activity logs recorded yet.")
        else:
            cols = [c for c in ["created_at", "event_type", "user_email", "details"] if c in logs_df.columns]
            st.dataframe(logs_df[cols], width="stretch", hide_index=True)
