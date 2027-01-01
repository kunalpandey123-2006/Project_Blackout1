"""9-Step Guided Privacy Assessment Workflow for Project Blackout."""

from __future__ import annotations

import streamlit as st

from dashboard.ui_helpers import (
    get_active_fingerprint,
    get_active_theme_accent,
    get_workflow_progress,
    render_kpi_card,
    render_page_banner,
    risk_badge_html,
    run_baseline_pipeline,
    run_full_auto_pipeline,
    run_mitigation_pipeline,
)
from modules.data_loader import profile_dataset
from modules.mitigation_engine import MitigationConfig
from modules.report_generator import generate_pdf_report
from modules.sample_data import get_sample_datasets


def render() -> None:
    render_page_banner(
        "GUIDED ASSESSMENT // 9-STEP PRIVACY WORKFLOW",
        "Step-by-step view of the automated pipeline — upload once to run all 9 steps and cache results without regenerating.",
    )

    progress = get_workflow_progress()
    done_count = sum(1 for v in progress.values() if v)
    pct = int(round(100.0 * done_count / len(progress)))

    st.progress(pct / 100.0, text=f"Assessment Progress: {done_count} / {len(progress)} Steps Completed ({pct}%)")

    # Compact 3x3 step checklist grid
    items = list(progress.items())
    for row_start in (0, 3, 6):
        cols = st.columns(3)
        for offset in range(3):
            label, is_done = items[row_start + offset]
            color = "#10B981" if is_done else "#64748B"
            icon = "DONE" if is_done else "PENDING"
            with cols[offset]:
                st.markdown(
                    f"""
                    <div class="pb-card" style="padding:10px 14px; border-left:4px solid {color}; margin-bottom:8px;">
                        <div style="font-size:0.74rem; color:{color}; font-weight:700; letter-spacing:0.05em;">{icon}</div>
                        <div style="font-size:0.90rem; color:#F8FAFC; font-weight:600;">{label}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    datasets = st.session_state.get("datasets", {})
    baseline_pii = st.session_state.get("baseline_pii")
    baseline_link = st.session_state.get("baseline_linkage")
    baseline_risk = st.session_state.get("baseline_risk")
    mit_risk = st.session_state.get("mitigated_risk")
    utility = st.session_state.get("utility_results")

    # Interactive quick actions for each phase
    with st.expander("Step 1–3 · Upload, Review & Column Mapping", expanded=True):
        st.caption(
            "Use **Blackout Copilot** or **Dataset Management** for CSV/Excel/JSON/Parquet/SQLite uploads or MySQL/PostgreSQL read-only connections, "
            "or load the built-in 24-row HR / Finance / Security sample testing set right here to run all 9 steps automatically."
        )
        c1, c2 = st.columns([1.4, 2.0])
        if c1.button("Load Small Sample Datasets & Run All 9 Steps", width="stretch"):
            s_ds, expected = get_sample_datasets(save_to_disk=True)
            with st.spinner("Running full automated 9-step privacy pipeline..."):
                res = run_full_auto_pipeline(
                    datasets=s_ds,
                    dataset_formats={k: "Sample CSV (Testing)" for k in s_ds},
                    assessment_name="Sample Testing Assessment (HR / Finance / Security)",
                    sample_expected=expected,
                    save_history=True,
                )
            if res["reused"]:
                st.info("Already loaded, analyzed, mitigated & exported — showing cached results (nothing regenerated).")
            else:
                st.success("Loaded HR, Finance, and Security sample datasets and completed all 9 steps in one go!")
            st.rerun()
        with c2:
            if datasets:
                profs = [profile_dataset(n, d) for n, d in datasets.items()]
                st.info(
                    f"Loaded **{len(profs)} dataset(s)** · **{sum(p['rows'] for p in profs):,} rows** · "
                    f"**{sum(p['missing_values'] for p in profs):,} missing cells** · "
                    f"**{sum(p['duplicate_rows'] for p in profs):,} duplicates**."
                )

    with st.expander("Step 4–6 · PII Detection, Cross-Dataset Linkage & Privacy Risk", expanded=True):
        st.caption(
            "Probabilistic risk results show **exposure likelihood** across shared quasi-identifiers — "
            "they never claim to prove real-world identity."
        )
        if st.button("Run Steps 4–6 (Scan PII, Linkage & Risk)", type="primary"):
            if baseline_risk and baseline_pii and baseline_link:
                st.info("Steps 4–6 already completed and cached for the active datasets (not re-run).")
            else:
                with st.spinner("Scanning PII, computing cross-dataset linkages, and scoring privacy risks..."):
                    run_baseline_pipeline(save_history=True)
                st.success("Steps 4–6 completed.")
                st.rerun()

        if baseline_risk:
            k1, k2, k3, k4 = st.columns(4)
            with k1:
                render_kpi_card("Direct PII Cols", str(baseline_pii["direct_pii_columns"] if baseline_pii else 0), "Unmasked direct IDs", "#EF4444")
            with k2:
                render_kpi_card("1:1 Unique Links", f"{baseline_link['overall_unique_match_rate'] if baseline_link else 0}%", "Cross-silo narrow matches", "#F97316")
            with k3:
                render_kpi_card("Baseline Risk", f"{baseline_risk['overall_risk_score']} / 100", baseline_risk["overall_classification"], baseline_risk["overall_color"])
            with k4:
                render_kpi_card("Unique Rows (k=1)", f"{baseline_risk['overall_uniqueness_pct']}%", f"Min k = {baseline_risk['overall_min_k']}", "#8B5CF6")

    with st.expander("Step 7–8 · Apply Recommended Mitigation & Compare Results", expanded=True):
        confirm = st.checkbox(
            "I confirm I want to apply privacy mitigation to a copy of the loaded datasets (originals will NOT be modified).",
            key="guided_confirm_mit",
        )
        if st.button("Apply Balanced Mitigation & Compare Before/After", disabled=not confirm):
            cfg = MitigationConfig(k_threshold=int(st.session_state.get("k_threshold", 5)), save_processed=True)
            with st.spinner("Applying generalization, suppression & anonymization..."):
                executed = run_mitigation_pipeline(cfg, save_history=True)
            if executed:
                st.success("Mitigation complete! Anonymized copies written to `data/anonymized/`.")
                st.rerun()
            else:
                st.info("Already mitigated with these exact settings — showing cached results (nothing regenerated).")

        if baseline_risk and mit_risk and utility:
            o_s = baseline_risk["overall_risk_score"]
            m_s = mit_risk["overall_risk_score"]
            red = round(100.0 * (o_s - m_s) / max(o_s, 0.01), 2) if o_s > 0 else 0.0
            st.markdown(
                f"Risk changed from **{o_s}** {risk_badge_html(baseline_risk['overall_classification'])} to "
                f"**{m_s}** {risk_badge_html(mit_risk['overall_classification'])} "
                f"(**-{red}% reduction** · **{utility['overall_utility_retention_pct']}% utility retained**).",
                unsafe_allow_html=True,
            )

    with st.expander("Step 9 · Export Executive Audit Report", expanded=True):
        if st.button("Generate PDF Privacy Assessment Report"):
            fp = get_active_fingerprint()
            cached_rep = st.session_state.get("pdf_report")
            if cached_rep and cached_rep.get("fingerprint") == fp:
                st.info(f"PDF report already generated & cached at `{cached_rep['saved_path']}` (not regenerated).")
            else:
                with st.spinner("Generating PDF report..."):
                    rep = generate_pdf_report(
                        assessment_name=st.session_state.get("assessment_name", "Guided Assessment"),
                        datasets=datasets,
                        pii_results=baseline_pii,
                        linkage_results=baseline_link,
                        orig_risk=baseline_risk,
                        mitigation_results=st.session_state.get("mitigation_results"),
                        mit_risk=mit_risk,
                        utility_results=utility,
                        save_to_disk=True,
                        theme_accent=get_active_theme_accent(),
                    )
                    rep["fingerprint"] = fp
                    st.session_state.pdf_report = rep
                st.success(f"Report saved to `{rep['saved_path']}`. Open **Reports** to download PDF, CSVs, ZIP, or JSON.")
        if st.session_state.get("pdf_report"):
            st.download_button(
                "Download PDF Report Now",
                data=st.session_state.pdf_report["pdf_bytes"],
                file_name="project_blackout_guided_report.pdf",
                mime="application/pdf",
            )
