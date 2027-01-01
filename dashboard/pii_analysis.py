"""PII Detection dashboard page using Regex + spaCy NER."""

from __future__ import annotations

import plotly.express as px
import streamlit as st

from dashboard.ui_helpers import render_kpi_card, render_page_banner, style_plotly_fig
from modules.pii_detector import detect_pii_across_datasets


def render() -> None:
    render_page_banner(
        "PII DETECTION // REGEX & SPACY NER SCANNER",
        "Identifies direct personal identifiers vs. quasi-identifiers across all loaded datasets with severity classification.",
    )

    datasets = st.session_state.get("datasets", {})
    if not datasets:
        st.warning("Load datasets in Dataset Management first.")
        return

    if st.button("Run Fresh PII & Quasi-Identifier Scan", type="primary"):
        st.session_state.baseline_pii = detect_pii_across_datasets(datasets)
        st.toast("PII detection scan completed.")

    pii = st.session_state.get("baseline_pii") or detect_pii_across_datasets(datasets)
    findings_df = pii["findings_df"]

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Total Detections", str(pii["total_findings"]), "Column-level matches", "#8B5CF6")
    with c2:
        render_kpi_card("Direct PII Columns", str(pii["direct_pii_columns"]), "Critical / High exposure", "#EF4444")
    with c3:
        render_kpi_card("Quasi-ID Columns", str(pii["quasi_id_columns"]), "Linkage risk drivers", "#F59E0B")
    with c4:
        render_kpi_card("Direct PII Hits", f"{pii['direct_pii_occurrences']:,}", "Unredacted cell occurrences", "#3B82F6")

    st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)

    if findings_df.empty:
        st.success("No direct or quasi-identifier findings detected.")
        return

    ch1, ch2 = st.columns(2)
    with ch1:
        sev_df = findings_df.groupby("Severity", as_index=False)["Occurrences"].sum()
        sev_colors = {"Critical": "#EF4444", "High": "#F97316", "Medium": "#F59E0B", "Low": "#10B981"}
        fig_s = px.bar(sev_df, x="Severity", y="Occurrences", color="Severity", color_discrete_map=sev_colors)
        st.plotly_chart(style_plotly_fig(fig_s, "Detected PII Occurrences by Severity"), width="stretch")

    with ch2:
        type_df = findings_df.groupby(["Identifier_Type", "Category"], as_index=False)["Occurrences"].sum()
        fig_t = px.bar(
            type_df,
            x="Category",
            y="Occurrences",
            color="Identifier_Type",
            color_discrete_map={"Direct Identifier": "#EF4444", "Quasi-Identifier": "#8B5CF6"},
        )
        st.plotly_chart(style_plotly_fig(fig_t, "Direct Identifiers vs. Quasi-Identifiers"), width="stretch")

    # Interactive filters
    f1, f2, f3 = st.columns(3)
    ds_filter = f1.multiselect("Filter Dataset", sorted(findings_df["Dataset"].unique()), default=sorted(findings_df["Dataset"].unique()))
    id_filter = f2.multiselect("Identifier Type", sorted(findings_df["Identifier_Type"].unique()), default=sorted(findings_df["Identifier_Type"].unique()))
    sev_filter = f3.multiselect("Severity", sorted(findings_df["Severity"].unique()), default=sorted(findings_df["Severity"].unique()))

    filtered = findings_df[
        findings_df["Dataset"].isin(ds_filter)
        & findings_df["Identifier_Type"].isin(id_filter)
        & findings_df["Severity"].isin(sev_filter)
    ]

    st.markdown("### Detailed PII & Quasi-Identifier Findings")
    st.dataframe(filtered, width="stretch", hide_index=True)

    col_d, col_q = st.columns(2)
    with col_d:
        st.markdown("#### Direct Identifiers (Must Remove or Pseudonymize)")
        st.dataframe(pii["direct_df"], width="stretch", hide_index=True)
    with col_q:
        st.markdown("#### Quasi-Identifiers (Must Generalize / Suppress Rare Combos)")
        st.dataframe(pii["quasi_df"], width="stretch", hide_index=True)
