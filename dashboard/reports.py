"""Reports & Executive PDF Audit Export dashboard page."""

from __future__ import annotations

import json
import zipfile
from datetime import datetime
from io import BytesIO

import pandas as pd
import streamlit as st

from dashboard.ui_helpers import render_kpi_card, render_page_banner, risk_badge_html
from modules.report_generator import generate_pdf_report


def render() -> None:
    render_page_banner(
        "REPORTS // EXECUTIVE PDF AUDIT & DATA EXPORTS",
        "Configure, preview, and download executive visual PDF audit reports, JSON summaries, and anonymized CSV/ZIP bundles.",
    )

    datasets = st.session_state.get("datasets", {})
    orig_risk = st.session_state.get("baseline_risk")
    pii_res = st.session_state.get("baseline_pii")
    link_res = st.session_state.get("baseline_linkage")
    mit_res = st.session_state.get("mitigation_results")
    mit_risk = st.session_state.get("mitigated_risk")
    utility = st.session_state.get("utility_results")

    if not datasets or not orig_risk:
        st.warning("Load datasets and run an assessment first.")
        return

    # Quick Live Report Snapshot KPIs
    o_score = float(orig_risk["overall_risk_score"])
    m_score = float(mit_risk["overall_risk_score"]) if mit_risk else None
    red_pct = round(100.0 * (o_score - m_score) / max(o_score, 0.01), 2) if (mit_risk and o_score > 0) else 0.0

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Datasets Included", str(len(datasets)), f"{sum(len(d) for d in datasets.values()):,} total records", "#3B82F6")
    with k2:
        render_kpi_card("Baseline Risk", f"{o_score} / 100", orig_risk["overall_classification"], orig_risk["overall_color"])
    with k3:
        if mit_risk:
            render_kpi_card("Post-Mitigation Risk", f"{m_score} / 100", f"-{red_pct}% risk reduction", mit_risk["overall_color"])
        else:
            render_kpi_card("Post-Mitigation Risk", "Pending", "Apply mitigation for full delta", "#64748B")
    with k4:
        if utility:
            render_kpi_card("Utility Retention", f"{utility['overall_utility_retention_pct']}%", f"{utility['record_retention_pct']}% rows kept", "#10B981")
        else:
            render_kpi_card("DPDP Checklist", "Ready", "Included in PDF audit", "#8B5CF6")

    st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)

    col_pdf, col_csv = st.columns([1.22, 1.0])

    with col_pdf:
        st.markdown("### 1. Executive Visual PDF Report Builder")
        r1, r2 = st.columns(2)
        report_title = r1.text_input("Assessment Report Name", value=st.session_state.get("assessment_name", "Project Blackout Audit"))
        analyst_name = r2.text_input("Analyst / Organization (optional)", value="", placeholder="e.g., Security Governance Team")
        exec_notes = st.text_area(
            "Executive Notes / Context (optional)",
            value="",
            height=68,
            placeholder="Optional audit scope notes, benchmark dataset IDs, or sign-off comments...",
        )

        opt1, opt2 = st.columns(2)
        include_charts = opt1.checkbox("Embed Vector Charts", value=True, help="Adds Risk Reduction, Dataset Comparison, PII Severity, and Utility Retention vector charts.")
        include_pii = opt1.checkbox("Include PII & Quasi-ID Table", value=True)
        include_dpdp = opt2.checkbox("Include DPDP Act 2023 Checklist", value=True)
        include_vuln = opt2.checkbox("Include Vulnerable Record Appendix", value=False, help="Appends top anonymized risk explanations per dataset.")

        active_theme_accent = "emerald" if str(st.session_state.get("ui_theme", "")).startswith("Emerald") else "purple"
        pdf_theme = st.selectbox(
            "PDF Accent Palette",
            options=["purple", "emerald"],
            index=0 if active_theme_accent == "purple" else 1,
            format_func=lambda t: "Cyber Purple & Navy" if t == "purple" else "Blackout Emerald & Navy",
        )

        if not (mit_res and mit_risk):
            st.caption("Tip: Apply mitigation in **Mitigation Centre** to include Before-vs-After comparison charts & Utility Retention inside the PDF.")

        if st.button("Generate Executive PDF Report", type="primary", width="stretch"):
            from dashboard.ui_helpers import get_active_fingerprint

            fp = st.session_state.get("last_pipeline_fingerprint") or get_active_fingerprint()
            report_sig = (
                fp,
                report_title,
                analyst_name,
                exec_notes,
                include_charts,
                include_pii,
                include_dpdp,
                include_vuln,
                pdf_theme,
            )
            rep_existing = st.session_state.get("pdf_report")
            if rep_existing and st.session_state.get("last_report_sig") == report_sig:
                st.info(f"Report already generated with these exact options — reusing cached PDF (`{rep_existing['saved_path']}`).")
            else:
                with st.spinner("Rendering multi-page vector PDF report..."):
                    rep = generate_pdf_report(
                        assessment_name=report_title,
                        datasets=datasets,
                        pii_results=pii_res,
                        linkage_results=link_res,
                        orig_risk=orig_risk,
                        mitigation_results=mit_res,
                        mit_risk=mit_risk,
                        utility_results=utility,
                        save_to_disk=True,
                        analyst_name=analyst_name,
                        executive_notes=exec_notes,
                        include_charts=include_charts,
                        include_pii_details=include_pii,
                        include_vulnerable_sample=include_vuln,
                        include_dpdp_checklist=include_dpdp,
                        theme_accent=pdf_theme,
                    )
                    rep["fingerprint"] = fp
                    st.session_state.pdf_report = rep
                    st.session_state.last_report_sig = report_sig
                size_kb = round(len(rep["pdf_bytes"]) / 1024, 1)
                st.success(f"PDF report generated ({size_kb} KB) and saved to `{rep['saved_path']}`")

        rep_cached = st.session_state.get("pdf_report")
        if rep_cached:
            st.download_button(
                label=f"Download PDF Audit Report ({round(len(rep_cached['pdf_bytes']) / 1024, 1)} KB)",
                data=rep_cached["pdf_bytes"],
                file_name=f"project_blackout_report_{datetime.now().strftime('%Y%m%d_%H%M')}.pdf",
                mime="application/pdf",
                width="stretch",
            )

        with st.expander("In-App Executive Summary Preview", expanded=False):
            st.markdown(
                f"**{report_title}** &nbsp;·&nbsp; Baseline: {risk_badge_html(orig_risk['overall_classification'])}"
                + (f" &nbsp;→&nbsp; Mitigated: {risk_badge_html(mit_risk['overall_classification'])}" if mit_risk else ""),
                unsafe_allow_html=True,
            )
            st.markdown(
                "- **Sections Included:** Cover Banner & KPI Cards · Dataset Quality · "
                + ("Vector Charts · " if include_charts else "")
                + ("PII Findings · " if include_pii else "")
                + "Cross-Dataset Linkage · Risk Formula · Mitigation & Utility · "
                + ("DPDP Act 2023 Checklist · " if include_dpdp else "")
                + "Remaining Risks & Recommendations"
                + (" · Vulnerable Record Appendix" if include_vuln else "")
            )
            st.dataframe(
                orig_risk["dataset_summary_df"][["Dataset", "Records", "Uniqueness_Pct", "Min_K", "Linkage_Rate_Pct", "Risk_Score", "Risk_Classification"]],
                width="stretch",
                hide_index=True,
            )

        # JSON summary export
        json_payload = {
            "assessment_name": report_title,
            "analyst": analyst_name or None,
            "generated_at": datetime.now().isoformat(),
            "baseline_risk": {
                "overall_risk_score": orig_risk["overall_risk_score"],
                "classification": orig_risk["overall_classification"],
                "uniqueness_pct": orig_risk["overall_uniqueness_pct"],
                "min_k": orig_risk["overall_min_k"],
                "avg_k": orig_risk["overall_avg_k"],
                "linkage_rate": orig_risk["overall_linkage_rate"],
            },
            "mitigated_risk": (
                {
                    "overall_risk_score": mit_risk["overall_risk_score"],
                    "classification": mit_risk["overall_classification"],
                    "uniqueness_pct": mit_risk["overall_uniqueness_pct"],
                    "min_k": mit_risk["overall_min_k"],
                    "avg_k": mit_risk["overall_avg_k"],
                    "linkage_rate": mit_risk["overall_linkage_rate"],
                }
                if mit_risk
                else None
            ),
            "utility_retention_pct": utility["overall_utility_retention_pct"] if utility else None,
        }
        st.download_button(
            label="Download Assessment Summary (JSON)",
            data=json.dumps(json_payload, indent=2).encode("utf-8"),
            file_name="project_blackout_summary.json",
            mime="application/json",
            width="stretch",
        )

    with col_csv:
        st.markdown("### 2. Download Anonymized Datasets")
        if not mit_res:
            st.info("Apply privacy mitigation in **Mitigation Centre** to generate anonymized CSV datasets.")
        else:
            mit_datasets = mit_res["mitigated_datasets"]
            zip_buf = BytesIO()
            with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
                for ds_name, df in mit_datasets.items():
                    csv_bytes = df.to_csv(index=False).encode("utf-8")
                    zf.writestr(f"{ds_name.lower()}_anonymized.csv", csv_bytes)

            st.download_button(
                label="Download All Anonymized Datasets (.ZIP)",
                data=zip_buf.getvalue(),
                file_name="project_blackout_anonymized_bundle.zip",
                mime="application/zip",
                type="primary",
                width="stretch",
            )

            st.markdown("#### Individual Anonymized CSV Exports")
            for ds_name, df in mit_datasets.items():
                st.download_button(
                    label=f"Download {ds_name}_anonymized.csv ({len(df):,} rows)",
                    data=df.to_csv(index=False).encode("utf-8"),
                    file_name=f"{ds_name.lower()}_anonymized.csv",
                    mime="text/csv",
                    width="stretch",
                    key=f"dl_csv_{ds_name}",
                )

            st.markdown("#### Mitigation Output File Paths")
            saved_paths = mit_res.get("saved_paths", {})
            if saved_paths:
                st.dataframe(
                    pd.DataFrame([{"Dataset": k, "Saved_Path": v} for k, v in saved_paths.items()]),
                    width="stretch",
                    hide_index=True,
                )
