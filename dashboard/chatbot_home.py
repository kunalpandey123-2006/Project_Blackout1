"""Chatbot Landing Page for Project Blackout — Conversational Privacy Risk Copilot.

Preserves the dark obsidian/navy + purple/blue cybersecurity aesthetic while
putting an AI chat interface, inline multi-format database/Excel/CSV uploader,
one-go automated end-to-end pipeline, strict idempotent caching, charts, tables,
and PDF/ZIP exports directly on the home screen.
"""

from __future__ import annotations

import hashlib
import html
from io import BytesIO
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from dashboard.ui_helpers import (
    get_active_fingerprint,
    reset_workspace_state,
    risk_badge_html,
    run_baseline_pipeline,
    run_full_auto_pipeline,
    style_plotly_fig,
)
from modules.copilot_engine import (
    build_anonymized_zip_bytes,
    build_welcome_message,
    classify_copilot_intent,
    summarize_full_auto_pipeline,
)
from modules.data_loader import (
    inspect_excel_sheets,
    inspect_sqlite_tables,
    load_excel_sheet,
    load_json_data,
    load_parquet_data,
    load_sqlite_table,
    load_uploaded_csv,
    profile_dataset,
    save_temp_sqlite,
)
from modules.mitigation_engine import MitigationConfig
from modules.sample_data import get_sample_datasets


def _ensure_chat_history() -> List[Dict[str, Any]]:
    if "chat_messages" not in st.session_state or not st.session_state.chat_messages:
        st.session_state.chat_messages = [
            {
                "role": "assistant",
                "text": build_welcome_message(
                    st.session_state.get("datasets", {}),
                    st.session_state.get("baseline_risk"),
                ),
            }
        ]
    if "chat_pending_mitigation" not in st.session_state:
        st.session_state.chat_pending_mitigation = False
    return st.session_state.chat_messages


def _append_message(role: str, text: str, artifact: Dict[str, Any] | None = None) -> None:
    msg: Dict[str, Any] = {"role": role, "text": text}
    if artifact:
        msg["artifact"] = artifact
    st.session_state.chat_messages.append(msg)


def _get_cached_zip_bytes() -> bytes | None:
    zip_bytes = st.session_state.get("anonymized_zip_bytes")
    if zip_bytes is not None:
        return zip_bytes
    mit_res = st.session_state.get("mitigation_results")
    if mit_res and mit_res.get("mitigated_datasets"):
        zip_bytes = build_anonymized_zip_bytes(mit_res["mitigated_datasets"])
        st.session_state.anonymized_zip_bytes = zip_bytes
        return zip_bytes
    return None


def _render_download_buttons(msg_idx: int, prefix: str = "chat_dl") -> None:
    rep = st.session_state.get("pdf_report")
    zip_bytes = _get_cached_zip_bytes()
    if not (rep or zip_bytes):
        return
    dc1, dc2 = st.columns(2)
    if rep:
        size_kb = round(len(rep["pdf_bytes"]) / 1024, 1)
        dc1.download_button(
            f"Download Executive PDF Report ({size_kb} KB)",
            data=rep["pdf_bytes"],
            file_name="project_blackout_privacy_report.pdf",
            mime="application/pdf",
            key=f"{prefix}_pdf_{msg_idx}",
            width="stretch",
            type="primary",
        )
    if zip_bytes:
        dc2.download_button(
            "Download Anonymized Datasets (.ZIP)",
            data=zip_bytes,
            file_name="project_blackout_anonymized_bundle.zip",
            mime="application/zip",
            key=f"{prefix}_zip_{msg_idx}",
            width="stretch",
        )


def _render_artifact(artifact: Dict[str, Any], msg_idx: int) -> None:
    kind = artifact.get("kind")

    if kind == "full_report":
        datasets = st.session_state.get("datasets", {})
        fmt_map = st.session_state.get("dataset_formats", {})
        pii = st.session_state.get("baseline_pii")
        link = st.session_state.get("baseline_linkage")
        orig = st.session_state.get("baseline_risk")
        mit = st.session_state.get("mitigated_risk")
        util = st.session_state.get("utility_results")

        if not (orig and mit and util):
            st.info("Upload datasets or click **Load Demo Data** to run the full automated pipeline.")
            return

        # Compact KPI Delta Strip (sized to avoid ellipsis truncation when sidebar opens)
        o_s, m_s = orig["overall_risk_score"], mit["overall_risk_score"]
        red = round(100.0 * (o_s - m_s) / max(o_s, 0.01), 2) if o_s > 0 else 0.0
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Risk Score (/100)", f"{m_s}", f"-{red}% (was {o_s})", delta_color="inverse")
        c2.metric("Uniqueness (k=1)", f"{mit['overall_uniqueness_pct']}%", f"was {orig['overall_uniqueness_pct']}%", delta_color="off")
        c3.metric("Min k", f"{mit['overall_min_k']}", f"was {orig['overall_min_k']}", delta_color="off")
        c4.metric("Utility Retained", f"{util['overall_utility_retention_pct']}%", f"{util['record_retention_pct']}% rows", delta_color="off")

        # Immediate PDF & ZIP export buttons
        _render_download_buttons(msg_idx, prefix="full_dl")

        # Inline Before vs. After Chart
        fig = go.Figure(
            data=[
                go.Bar(
                    name="Original Baseline",
                    x=["Risk Score", "Uniqueness %", "Linkage %"],
                    y=[o_s, orig["overall_uniqueness_pct"], orig["overall_linkage_rate"]],
                    marker_color="#EF4444",
                ),
                go.Bar(
                    name="After Mitigation",
                    x=["Risk Score", "Uniqueness %", "Linkage %"],
                    y=[m_s, mit["overall_uniqueness_pct"], mit["overall_linkage_rate"]],
                    marker_color="#10B981",
                ),
            ]
        )
        fig.update_layout(barmode="group", yaxis_range=[0, 110])
        st.plotly_chart(
            style_plotly_fig(fig, "Before vs. After Privacy Risk Reduction", height=265),
            width="stretch",
            key=f"chat_full_comp_chart_{msg_idx}",
        )

        # Dataset Quality Summary
        if datasets:
            rows = []
            for name, df in datasets.items():
                p = profile_dataset(name, df, file_format=fmt_map.get(name, "CSV (.csv)"))
                rows.append(
                    {
                        "Dataset": p["dataset"],
                        "Format": p["file_format"],
                        "Rows": p["rows"],
                        "Cols": p["columns"],
                        "Missing": p["missing_values"],
                        "Duplicates": p["duplicate_rows"],
                        "Completeness %": p["completeness_pct"],
                    }
                )
            with st.expander("Dataset Summary & Quality Profile", expanded=False):
                st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

        # Deep-dive Expanders (all reading cached session objects — zero re-computation)
        if pii and not pii["findings_df"].empty:
            with st.expander(
                f"PII & Quasi-Identifier Findings ({pii['direct_pii_columns']} direct · {pii['quasi_id_columns']} quasi-IDs)",
                expanded=False,
            ):
                fdf = pii["findings_df"]
                sev_df = fdf.groupby("Severity", as_index=False)["Occurrences"].sum()
                pfig = px.bar(
                    sev_df,
                    x="Severity",
                    y="Occurrences",
                    color="Severity",
                    color_discrete_map={"Critical": "#EF4444", "High": "#F97316", "Medium": "#F59E0B", "Low": "#10B981"},
                )
                st.plotly_chart(
                    style_plotly_fig(pfig, "PII Occurrences by Severity", height=240),
                    width="stretch",
                    key=f"chat_full_pii_chart_{msg_idx}",
                )
                st.dataframe(fdf, width="stretch", hide_index=True)

        if link and not link["pairwise_df"].empty:
            with st.expander(
                f"Cross-Dataset Linkage & Exposed Combinations ({link['overall_linkage_match_rate']}% narrow match)",
                expanded=False,
            ):
                lfig = px.bar(
                    link["pairwise_df"],
                    x="Composite_Key",
                    y="Unique_1to1_Matches",
                    color="Dataset_Pair",
                    barmode="group",
                    color_discrete_sequence=["#EF4444", "#8B5CF6", "#3B82F6"],
                )
                st.plotly_chart(
                    style_plotly_fig(lfig, "Unique 1:1 Cross-Silo Matches", height=240),
                    width="stretch",
                    key=f"chat_full_link_chart_{msg_idx}",
                )
                if not link["exposed_combos_df"].empty:
                    st.dataframe(link["exposed_combos_df"].head(20), width="stretch", hide_index=True)

        with st.expander(f"Risk Posture & Vulnerable Record Explanations (Baseline {o_s} -> {m_s})", expanded=False):
            ds_df = orig["dataset_summary_df"]
            st.dataframe(ds_df.drop(columns=["Risk_Color"]), width="stretch", hide_index=True)
            first_ds = next(iter(orig["record_risk_tables"]), None)
            if first_ds:
                vuln = orig["record_risk_tables"][first_ds].sort_values("Risk_Score", ascending=False).head(8)
                st.caption(f"Top baseline vulnerable records in `{first_ds}` (probabilistic exposure, not proof of identity):")
                st.dataframe(vuln, width="stretch", hide_index=True)

        with st.expander(f"Data Utility Retention Breakdown ({util['overall_utility_retention_pct']}%)", expanded=False):
            u1, u2, u3 = st.columns(3)
            age_m = util["age_metrics"]
            txn_m = util["transaction_amount_metrics"]
            u1.metric("Composite Utility", f"{util['overall_utility_retention_pct']}%")
            u2.metric("Avg Age Retention", f"{age_m['retention_pct']}%" if age_m.get("available") else "N/A")
            u3.metric("Avg Txn Amt Retention", f"{txn_m['retention_pct']}%" if txn_m.get("available") else "N/A")
            st.caption(f"Records retained: `{util['mitigated_rows']:,} / {util['original_rows']:,}` ({util['record_retention_pct']}%)")

    elif kind == "pii":
        pii = st.session_state.get("baseline_pii")
        if not pii or pii["findings_df"].empty:
            st.success("Zero direct PII or quasi-identifier findings currently detected.")
            return
        fdf = pii["findings_df"]
        c1, c2, c3 = st.columns(3)
        c1.metric("Direct PII Columns", pii["direct_pii_columns"])
        c2.metric("Quasi-ID Columns", pii["quasi_id_columns"])
        c3.metric("Direct PII Hits", f"{pii['direct_pii_occurrences']:,}")
        sev_df = fdf.groupby("Severity", as_index=False)["Occurrences"].sum()
        fig = px.bar(
            sev_df,
            x="Severity",
            y="Occurrences",
            color="Severity",
            color_discrete_map={"Critical": "#EF4444", "High": "#F97316", "Medium": "#F59E0B", "Low": "#10B981"},
        )
        st.plotly_chart(style_plotly_fig(fig, "PII Occurrences by Severity", height=270), width="stretch", key=f"chat_pii_chart_{msg_idx}")
        st.dataframe(fdf, width="stretch", hide_index=True)

    elif kind == "linkage":
        link = st.session_state.get("baseline_linkage")
        if not link or link["pairwise_df"].empty:
            st.info("Need at least 2 datasets with shared quasi-identifiers to calculate cross-dataset linkage.")
            return
        c1, c2, c3 = st.columns(3)
        c1.metric("Shared QIs", len(link["shared_columns"]))
        c2.metric("Narrow Match Rate", f"{link['overall_linkage_match_rate']}%")
        c3.metric("Unique 1:1 Rate", f"{link['overall_unique_match_rate']}%")
        fig = px.bar(
            link["pairwise_df"],
            x="Composite_Key",
            y="Unique_1to1_Matches",
            color="Dataset_Pair",
            barmode="group",
            color_discrete_sequence=["#EF4444", "#8B5CF6", "#3B82F6"],
        )
        st.plotly_chart(style_plotly_fig(fig, "Unique 1:1 Cross-Silo Matches", height=270), width="stretch", key=f"chat_link_chart_{msg_idx}")
        if not link["exposed_combos_df"].empty:
            st.dataframe(link["exposed_combos_df"].head(20), width="stretch", hide_index=True)

    elif kind == "risk":
        risk = st.session_state.get("baseline_risk")
        if not risk:
            st.warning("No risk assessment available yet.")
            return
        ds_df = risk["dataset_summary_df"]
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Overall Risk", f"{risk['overall_risk_score']} / 100")
        c2.metric("Classification", risk["overall_classification"])
        c3.metric("Uniqueness (k=1)", f"{risk['overall_uniqueness_pct']}%")
        c4.metric("Min / Avg k", f"{risk['overall_min_k']} / {risk['overall_avg_k']}")
        fig = go.Figure(
            data=[
                go.Bar(name="Risk Score", x=ds_df["Dataset"], y=ds_df["Risk_Score"], marker_color=ds_df["Risk_Color"].tolist()),
                go.Bar(name="Uniqueness %", x=ds_df["Dataset"], y=ds_df["Uniqueness_Pct"], marker_color="#3B82F6"),
            ]
        )
        fig.update_layout(barmode="group", yaxis_range=[0, 110])
        st.plotly_chart(style_plotly_fig(fig, "Dataset-Wise Risk & Uniqueness", height=270), width="stretch", key=f"chat_risk_chart_{msg_idx}")
        st.dataframe(ds_df.drop(columns=["Risk_Color"]), width="stretch", hide_index=True)
        first_ds = next(iter(risk["record_risk_tables"]), None)
        if first_ds:
            vuln = risk["record_risk_tables"][first_ds].sort_values("Risk_Score", ascending=False).head(8)
            st.caption(f"Top vulnerable records in `{first_ds}` (probabilistic risk exposure, not proof of identity):")
            st.dataframe(vuln, width="stretch", hide_index=True)

    elif kind == "datasets":
        datasets = st.session_state.get("datasets", {})
        fmt_map = st.session_state.get("dataset_formats", {})
        if not datasets:
            st.info("No datasets loaded yet. Use **Upload Database / Files** below to import data.")
            return
        rows = []
        for name, df in datasets.items():
            p = profile_dataset(name, df, file_format=fmt_map.get(name, "CSV (.csv)"))
            rows.append(
                {
                    "Dataset": p["dataset"],
                    "Format": p["file_format"],
                    "Rows": p["rows"],
                    "Cols": p["columns"],
                    "Missing": p["missing_values"],
                    "Duplicates": p["duplicate_rows"],
                    "Completeness %": p["completeness_pct"],
                }
            )
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

    elif kind == "comparison":
        orig = st.session_state.get("baseline_risk")
        mit = st.session_state.get("mitigated_risk")
        util = st.session_state.get("utility_results")
        if not (orig and mit and util):
            st.info("Apply mitigation first to view Before vs. After results.")
            return
        o_s, m_s = orig["overall_risk_score"], mit["overall_risk_score"]
        red = round(100.0 * (o_s - m_s) / max(o_s, 0.01), 2) if o_s > 0 else 0.0
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Risk Score (/100)", f"{m_s}", f"-{red}% (was {o_s})", delta_color="inverse")
        c2.metric("Uniqueness (k=1)", f"{mit['overall_uniqueness_pct']}%", f"was {orig['overall_uniqueness_pct']}%", delta_color="off")
        c3.metric("Min k", f"{mit['overall_min_k']}", f"was {orig['overall_min_k']}", delta_color="off")
        c4.metric("Utility Retained", f"{util['overall_utility_retention_pct']}%")

        fig = go.Figure(
            data=[
                go.Bar(name="Original Baseline", x=["Risk Score", "Uniqueness %", "Linkage %"], y=[o_s, orig["overall_uniqueness_pct"], orig["overall_linkage_rate"]], marker_color="#EF4444"),
                go.Bar(name="After Mitigation", x=["Risk Score", "Uniqueness %", "Linkage %"], y=[m_s, mit["overall_uniqueness_pct"], mit["overall_linkage_rate"]], marker_color="#10B981"),
            ]
        )
        fig.update_layout(barmode="group", yaxis_range=[0, 110])
        st.plotly_chart(style_plotly_fig(fig, "Before vs. After Privacy Risk Reduction", height=270), width="stretch", key=f"chat_comp_chart_{msg_idx}")
        _render_download_buttons(msg_idx, prefix="cmp_dl")

    elif kind == "utility":
        util = st.session_state.get("utility_results")
        if not util:
            st.info("Apply mitigation first to measure analytical utility retention.")
            return
        c1, c2, c3 = st.columns(3)
        c1.metric("Composite Utility", f"{util['overall_utility_retention_pct']}%")
        age_m = util["age_metrics"]
        txn_m = util["transaction_amount_metrics"]
        c2.metric("Avg Age Retention", f"{age_m['retention_pct']}%" if age_m.get("available") else "N/A")
        c3.metric("Avg Txn Amt Retention", f"{txn_m['retention_pct']}%" if txn_m.get("available") else "N/A")
        st.caption(f"Records retained: `{util['mitigated_rows']:,} / {util['original_rows']:,}` ({util['record_retention_pct']}%)")

    elif kind == "report":
        _render_download_buttons(msg_idx, prefix="chat_dl")


def _execute_auto_pipeline_and_log(
    loaded_names: List[str],
    datasets: Dict[str, pd.DataFrame],
    fmt_map: Dict[str, str],
    assessment_name: str,
    sample_expected: Any = None,
    user_label: str | None = None,
) -> Dict[str, Any]:
    """Run the entire privacy pipeline once (or restore from cache) and append a single rich chat bubble."""
    with st.spinner("Running full automated pipeline in one go (PII → Linkage → Risk → Mitigation → Utility → PDF/ZIP)..."):
        result = run_full_auto_pipeline(
            datasets=datasets,
            dataset_formats=fmt_map,
            assessment_name=assessment_name,
            sample_expected=sample_expected,
            save_history=True,
        )
    if user_label:
        _append_message("user", user_label)
    summary = summarize_full_auto_pipeline(
        loaded_names=loaded_names,
        datasets=datasets,
        fmt_map=fmt_map,
        pii_res=st.session_state.baseline_pii,
        link_res=st.session_state.baseline_linkage,
        orig_risk=st.session_state.baseline_risk,
        mit_risk=st.session_state.mitigated_risk,
        utility_res=st.session_state.utility_results,
        pdf_path=result.get("pdf_path"),
        reused=bool(result.get("reused")),
    )
    _append_message("assistant", summary, {"kind": "full_report"})
    return result


def _has_cached_full_result() -> bool:
    fp = get_active_fingerprint()
    return (
        bool(fp)
        and st.session_state.get("last_pipeline_fingerprint") == fp
        and st.session_state.get("mitigated_risk") is not None
        and st.session_state.get("utility_results") is not None
        and st.session_state.get("pdf_report") is not None
    )


def _handle_user_prompt(prompt: str) -> None:
    _append_message("user", prompt)
    intent = classify_copilot_intent(prompt)

    if intent == "clear_chat":
        reset_workspace_state()
        st.session_state.chat_messages = []
        st.session_state.chat_pending_mitigation = False
        _ensure_chat_history()
        return

    if intent == "load_samples":
        s_ds, expected = get_sample_datasets(save_to_disk=True)
        s_fmt = {k: "Sample CSV (Testing)" for k in s_ds}
        _execute_auto_pipeline_and_log(
            loaded_names=list(s_ds.keys()),
            datasets=s_ds,
            fmt_map=s_fmt,
            assessment_name="Copilot Demo (HR / Finance / Security)",
            sample_expected=expected,
        )
        return

    if not st.session_state.get("datasets"):
        _append_message(
            "assistant",
            "No datasets are currently loaded. Drop files in **`+ Upload Database / Files`** below "
            "(CSV, Excel, JSON, Parquet, SQLite) or click **`Load Demo Data`** to run the full pipeline automatically.",
        )
        return

    # Ensure baseline exists (never regenerate if already computed!)
    if not st.session_state.get("baseline_risk"):
        run_baseline_pipeline(save_history=False)

    if intent == "pii_scan":
        pii = st.session_state.baseline_pii
        _append_message(
            "assistant",
            f"Showing cached hybrid **Regex + spaCy NER** findings (no re-scan needed):\n"
            f"- **Direct Identifiers:** `{pii['direct_pii_columns']}` column(s) (`{pii['direct_pii_occurrences']:,}` cell hits)\n"
            f"- **Quasi-Identifiers:** `{pii['quasi_id_columns']}` column(s) that can combine to re-identify records",
            {"kind": "pii"},
        )
    elif intent == "linkage":
        link = st.session_state.baseline_linkage
        _append_message(
            "assistant",
            f"Showing cached **Cross-Dataset Linkage** findings across `{len(link['shared_columns'])}` shared quasi-identifier column(s) "
            f"(`{', '.join(sorted(link['shared_columns'].keys())) or 'none'}`):\n"
            f"- **Narrow Linkage Match Rate:** `{link['overall_linkage_match_rate']}%`\n"
            f"- **Unique `1:1` Match Rate:** `{link['overall_unique_match_rate']}%`\n\n"
            "*Reminder: Matching records measures probabilistic exposure risk, not proof of real-world identity.*",
            {"kind": "linkage"},
        )
    elif intent == "risk":
        risk = st.session_state.baseline_risk
        _append_message(
            "assistant",
            f"Showing cached **Privacy Risk Posture**: **`{risk['overall_risk_score']} / 100` ({risk['overall_classification']})**\n"
            f"- **Vulnerable Records:** `{risk['vulnerable_records']:,} / {risk['total_records']:,}`\n"
            f"- **Uniqueness (`k=1`):** `{risk['overall_uniqueness_pct']}%` · **Min `k`:** `{risk['overall_min_k']}` · **Avg `k`:** `{risk['overall_avg_k']}`\n"
            f"- **Min `l`-diversity:** `{risk['overall_min_l']}` (Target `k ≥ {risk['k_threshold']}`, `l ≥ {risk['l_threshold']}`)",
            {"kind": "risk"},
        )
    elif intent == "mitigate":
        if st.session_state.get("mitigated_risk") is not None and st.session_state.get("last_mitigation_fingerprint") == get_active_fingerprint():
            orig = st.session_state.baseline_risk
            mit = st.session_state.mitigated_risk
            util = st.session_state.utility_results
            red = round(100.0 * (orig["overall_risk_score"] - mit["overall_risk_score"]) / max(orig["overall_risk_score"], 0.01), 2)
            _append_message(
                "assistant",
                f"**Already Mitigated & Cached** (not regenerated): Risk dropped **`-{red}%`** "
                f"(`{orig['overall_risk_score']} {orig['overall_classification']}` → **`{mit['overall_risk_score']} {mit['overall_classification']}`**), "
                f"retaining **`{util['overall_utility_retention_pct']}%`** utility.",
                {"kind": "comparison"},
            )
            return
        st.session_state.chat_pending_mitigation = True
        _append_message(
            "assistant",
            "I'm ready to run **Balanced Privacy Mitigation + PDF & ZIP Export** on a **copy** of your active workspace "
            "(original files are **never** modified):\n"
            "- Remove detected Direct Identifiers (names, emails, phones, addresses)\n"
            "- Pseudonymize Account / Badge / Local IDs into salted `ANON-` tokens\n"
            "- Generalize Ages (`10-year bands`), mask trailing `3` digits of PIN/ZIP codes, and group granular categories\n"
            "- Mask rare quasi-identifier combinations failing `k < " + str(st.session_state.get("k_threshold", 5)) + "`\n\n"
            "Click **Confirm & Run Full Mitigation + Export** right below (once generated, it stays cached).",
        )
    elif intent == "compare":
        if not st.session_state.get("mitigated_risk"):
            _append_message("assistant", "No mitigation has been run yet on the default workspace. Upload datasets or click **`Apply Mitigation`** to run the full pipeline once!")
        else:
            orig = st.session_state.baseline_risk
            mit = st.session_state.mitigated_risk
            util = st.session_state.utility_results
            red = round(100.0 * (orig["overall_risk_score"] - mit["overall_risk_score"]) / max(orig["overall_risk_score"], 0.01), 2)
            _append_message(
                "assistant",
                f"Showing cached **Before vs. After** comparison: risk dropped **`{red}%`** (`{orig['overall_risk_score']} {orig['overall_classification']}` → `{mit['overall_risk_score']} {mit['overall_classification']}`), while retaining **`{util['overall_utility_retention_pct']}%`** analytical utility.",
                {"kind": "comparison"},
            )
    elif intent == "utility":
        if not st.session_state.get("utility_results"):
            _append_message("assistant", "Upload datasets or click **`Apply Mitigation`** first so analytical utility is computed once and cached.")
        else:
            u = st.session_state.utility_results
            _append_message(
                "assistant",
                f"Showing cached **Data Utility Retention: `{u['overall_utility_retention_pct']}%`** (`{u['record_retention_pct']}%` rows kept).",
                {"kind": "utility"},
            )
    elif intent == "report":
        if _has_cached_full_result():
            rep = st.session_state.pdf_report
            _append_message(
                "assistant",
                f"Showing your **already-generated Executive PDF Report & Anonymized ZIP Bundle** (cached from `{rep['saved_path']}` — not regenerated).",
                {"kind": "report"},
            )
        else:
            datasets = st.session_state.datasets
            _execute_auto_pipeline_and_log(
                loaded_names=list(datasets.keys()),
                datasets=datasets,
                fmt_map=st.session_state.get("dataset_formats", {k: "Tabular" for k in datasets}),
                assessment_name=st.session_state.get("assessment_name", "Blackout Copilot Audit"),
                sample_expected=st.session_state.get("sample_expected"),
            )
    elif intent == "datasets":
        _append_message("assistant", "Here is the live overview of all datasets currently loaded in your workspace:", {"kind": "datasets"})
    else:
        _append_message(
            "assistant",
            "Drop your datasets in **`+ Upload Database / Files`** below — I automatically run **everything in one go**:\n"
            "1. File validation, profiling & column mapping\n"
            "2. Hybrid **Regex + spaCy NER** PII & quasi-ID detection\n"
            "3. **Cross-dataset linkage** & rare/unique combo detection\n"
            "4. **`k`-anonymity / `l`-diversity** & composite risk scoring\n"
            "5. **Balanced privacy mitigation** (originals untouched)\n"
            "6. **Before vs. After** comparison & **Utility Retention**\n"
            "7. **Executive 4-page PDF + Anonymized ZIP** export & **SQLite history** snapshot\n\n"
            "Once generated, results are **cached** and never regenerate unnecessarily!",
        )


def _ingest_selected_files(
    mode: str,
    simple_files: list[tuple[str, str, bytes]],
    excel_choices: Dict[str, tuple[bytes, list[str]]],
    sqlite_choices: Dict[str, tuple[Path, list[str]]],
) -> tuple[Dict[str, pd.DataFrame], Dict[str, str], List[str], List[str]]:
    new_ds = {} if mode.startswith("Replace") else dict(st.session_state.get("datasets", {}))
    new_fmt = {} if mode.startswith("Replace") else dict(st.session_state.get("dataset_formats", {}))
    loaded_names: List[str] = []
    errors: List[str] = []

    save_disk = bool(st.session_state.get("save_datasets_to_disk", False))
    for fname, ext, raw in simple_files:
        try:
            if ext == ".csv":
                name, df, prof, _ = load_uploaded_csv(BytesIO(raw), fname, save_to_uploads=save_disk)
            elif ext == ".json":
                name, df, prof, _ = load_json_data(raw, fname, save_to_uploads=save_disk)
            elif ext == ".parquet":
                name, df, prof, _ = load_parquet_data(raw, fname, save_to_uploads=save_disk)
            else:
                raise ValueError(f"Unsupported format {ext}")
            new_ds[name] = df
            new_fmt[name] = prof["file_format"]
            loaded_names.append(name)
        except Exception as exc:
            errors.append(f"{fname}: {exc}")

    for fname, (raw, sel_sheets) in excel_choices.items():
        for sh in sel_sheets:
            try:
                name, df, prof, _ = load_excel_sheet(raw, fname, sh, save_to_uploads=save_disk)
                new_ds[name] = df
                new_fmt[name] = prof["file_format"]
                loaded_names.append(name)
            except Exception as exc:
                errors.append(f"{fname}::{sh}: {exc}")

    for fname, (tmp_path, sel_tables) in sqlite_choices.items():
        for tbl in sel_tables:
            try:
                name, df, prof, _ = load_sqlite_table(tmp_path, tbl, source_label=fname)
                new_ds[name] = df
                new_fmt[name] = prof["file_format"]
                loaded_names.append(name)
            except Exception as exc:
                errors.append(f"{fname}::{tbl}: {exc}")

    return new_ds, new_fmt, loaded_names, errors


def _render_attachment_panel() -> None:
    """Render an inline multi-format uploader that auto-runs the entire pipeline once on upload."""
    with st.expander("+ Upload Database / Files (CSV, Excel, JSON, Parquet, SQLite) or Demo Data", expanded=False):
        st.caption(
            "Drop **CSV**, **JSON**, or **Parquet** files to **automatically run the full pipeline in one go** "
            "(Excel & SQLite offer quick sheet/table selection first). Once analyzed, identical uploads are **cached** and will not regenerate. "
            "For **PostgreSQL / MySQL**, open **`☰` → Dataset Management → Database Connect (SQL)**."
        )
        mode = st.radio(
            "When importing",
            ["Replace active workspace", "Append to active workspace"],
            horizontal=True,
            key="chat_upload_mode",
        )
        st.checkbox(
            "Save uploaded datasets to local disk (default: off — keep in memory only)",
            value=False,
            key="save_datasets_to_disk",
            help="Privacy-by-default: uploaded files stay in memory unless you explicitly opt in.",
        )
        uploader_nonce = int(st.session_state.get("chat_uploader_nonce", 0))
        files = st.file_uploader(
            "Drop one or more databases / spreadsheets / CSV files here",
            type=["csv", "xlsx", "xls", "json", "parquet", "db", "sqlite", "sqlite3"],
            accept_multiple_files=True,
            key=f"chat_universal_uploader_{uploader_nonce}",
        )

        excel_choices: Dict[str, tuple[bytes, list[str]]] = {}
        sqlite_choices: Dict[str, tuple[Path, list[str]]] = {}
        simple_files: list[tuple[str, str, bytes]] = []

        if files:
            file_hashes = []
            for up in files:
                ext = Path(up.name).suffix.lower()
                raw = up.getvalue()
                file_hashes.append((up.name, hashlib.sha256(raw).hexdigest()))
                if ext in {".xlsx", ".xls"}:
                    try:
                        sheets = inspect_excel_sheets(raw, up.name)
                        default_sheets = sheets if len(sheets) <= 3 else ([sheets[0]] if sheets else [])
                        sel = st.multiselect(
                            f"Excel `{up.name}` — select worksheet(s)",
                            options=sheets,
                            default=default_sheets,
                            key=f"chat_xl_{up.name}_{len(raw)}",
                        )
                        excel_choices[up.name] = (raw, sel)
                    except Exception as exc:
                        st.error(f"Could not read `{up.name}`: {exc}")
                elif ext in {".db", ".sqlite", ".sqlite3"}:
                    try:
                        ck = f"chat_sq_tmp_{up.name}_{len(raw)}"
                        if ck not in st.session_state or not Path(st.session_state[ck]).exists():
                            st.session_state[ck] = str(save_temp_sqlite(raw, up.name))
                        tmp_path = Path(st.session_state[ck])
                        tables = inspect_sqlite_tables(tmp_path)
                        sel = st.multiselect(
                            f"SQLite `{up.name}` — select table(s) (read-only)",
                            options=tables,
                            default=tables[:3] if tables else [],
                            key=f"chat_sq_{up.name}_{len(raw)}",
                        )
                        sqlite_choices[up.name] = (tmp_path, sel)
                    except Exception as exc:
                        st.error(f"Could not inspect `{up.name}`: {exc}")
                else:
                    simple_files.append((up.name, ext, raw))
                    st.caption(f"Ready: `{up.name}` ({ext}, {round(len(raw) / 1024, 1)} KB)")

            file_sig = (mode, tuple(sorted(file_hashes)))
            has_multi_picker = bool(excel_choices or sqlite_choices)

            if not has_multi_picker and simple_files:
                # Zero-click one-go auto-pipeline for unambiguous CSV / JSON / Parquet uploads!
                if st.session_state.get("last_chat_upload_sig") == file_sig:
                    st.success("Already uploaded, analyzed, mitigated & exported (cached — will not regenerate).")
                else:
                    new_ds, new_fmt, loaded_names, errors = _ingest_selected_files(mode, simple_files, {}, {})
                    for e in errors:
                        st.error(e)
                    st.session_state.last_chat_upload_sig = file_sig
                    if loaded_names:
                        _execute_auto_pipeline_and_log(
                            loaded_names=loaded_names,
                            datasets=new_ds,
                            fmt_map=new_fmt,
                            assessment_name="Copilot Auto Upload Assessment",
                            user_label=f"Uploaded {len(loaded_names)} dataset(s): {', '.join(loaded_names)}",
                        )
                        st.rerun()
            elif has_multi_picker:
                sub_sig = (
                    mode,
                    tuple(sorted(file_hashes)),
                    tuple(sorted((k, tuple(v[1])) for k, v in excel_choices.items())),
                    tuple(sorted((k, tuple(v[1])) for k, v in sqlite_choices.items())),
                )
                already_done = st.session_state.get("last_chat_upload_sig") == sub_sig
                if already_done:
                    st.success("Already imported, analyzed, mitigated & exported (cached — will not regenerate).")
                if st.button(
                    "Import & Run Full Pipeline (One Go)" if not already_done else "Show Cached Full Report",
                    type="primary",
                    width="stretch",
                    key="chat_do_upload",
                ):
                    new_ds, new_fmt, loaded_names, errors = _ingest_selected_files(
                        mode, simple_files, excel_choices, sqlite_choices
                    )
                    for e in errors:
                        st.error(e)
                    if loaded_names:
                        st.session_state.last_chat_upload_sig = sub_sig
                        _execute_auto_pipeline_and_log(
                            loaded_names=loaded_names,
                            datasets=new_ds,
                            fmt_map=new_fmt,
                            assessment_name="Copilot Auto Upload Assessment",
                            user_label=f"Imported {len(loaded_names)} dataset(s): {', '.join(loaded_names)}",
                        )
                        st.rerun()

        # Quick demo-video dataset button right inside the upload tray
        c_demo, c_clr = st.columns([1.6, 1.0])
        if c_demo.button("Load 3 Demo Sample Datasets (HR · Finance · Security)", width="stretch", key="chat_load_demo_btn"):
            _handle_user_prompt("Load sample data")
            st.rerun()
        if c_clr.button("Clear Chat & Loaded Data", width="stretch", key="chat_clear_btn"):
            _handle_user_prompt("clear chat")
            st.rerun()


def render() -> None:
    messages = _ensure_chat_history()

    # Sleek Chatbot Hero Header
    auth_user = st.session_state.get("auth_user") or {}
    greet = f"Welcome, {html.escape(str(auth_user['full_name']))} · " if auth_user.get("full_name") else ""
    risk = st.session_state.get("baseline_risk")
    badge_html = risk_badge_html(risk["overall_classification"]) if risk else "<span style='color:#94A3B8;'>Empty — upload data</span>"
    mit_risk = st.session_state.get("mitigated_risk")
    mit_chip = f" &nbsp;→&nbsp; Mitigated: {risk_badge_html(mit_risk['overall_classification'])}" if mit_risk else ""
    cached_chip = " &nbsp;·&nbsp; <span style='color:#10B981;font-weight:700;'>CACHED</span>" if _has_cached_full_result() else ""

    st.markdown(
        f"""
        <div class="pb-chat-hero">
            <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:10px;">
                <div>
                    <div class="pb-title" style="font-size:1.75rem;">PROJECT BLACKOUT // PRIVACY COPILOT</div>
                    <div class="pb-subtitle">
                        {greet}Detect. Analyse. Protect. · Upload once → auto-runs full pipeline (cached) · Click <b>☰</b> for all pages
                    </div>
                </div>
                <div style="font-size:0.82rem; color:#CBD5E1;">
                    Status: {badge_html}{mit_chip}{cached_chip}
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Quick Prompt Chips (read from cache once generated!)
    chip_cols = st.columns(6)
    chips = [
        ("Load Demo Data", "Load sample data"),
        ("Scan PII", "Scan for PII"),
        ("Check Linkage", "Check cross-dataset linkage"),
        ("Assess Risk", "What is the privacy risk?"),
        ("Apply Mitigation", "Apply mitigation"),
        ("Export PDF", "Generate PDF report"),
    ]
    for col, (lbl, prompt_text) in zip(chip_cols, chips):
        if col.button(lbl, width="stretch", key=f"chip_{lbl}"):
            _handle_user_prompt(prompt_text)
            st.rerun()

    # Inline Multi-Format Auto-Pipeline Upload Bar
    _render_attachment_panel()

    # Scrollable Conversation History
    for idx, msg in enumerate(messages):
        avatar = "🛡️" if msg["role"] == "assistant" else "👤"
        with st.chat_message(msg["role"], avatar=avatar):
            st.markdown(msg["text"])
            if msg.get("artifact"):
                _render_artifact(msg["artifact"], idx)

    # Confirmation card only when default workspace hasn't been mitigated yet
    if st.session_state.get("chat_pending_mitigation"):
        st.warning("Confirm before running mitigation + PDF/ZIP export (original datasets stay untouched):")
        cc1, cc2 = st.columns([1.4, 1.0])
        if cc1.button("Confirm & Run Full Mitigation + Export", type="primary", width="stretch", key="chat_confirm_mit"):
            st.session_state.chat_pending_mitigation = False
            datasets = st.session_state.datasets
            _execute_auto_pipeline_and_log(
                loaded_names=list(datasets.keys()),
                datasets=datasets,
                fmt_map=st.session_state.get("dataset_formats", {k: "Tabular" for k in datasets}),
                assessment_name=st.session_state.get("assessment_name", "Blackout Copilot Audit"),
                sample_expected=st.session_state.get("sample_expected"),
            )
            st.rerun()
        if cc2.button("Cancel", width="stretch", key="chat_cancel_mit"):
            st.session_state.chat_pending_mitigation = False
            _append_message("assistant", "Cancelled mitigation. No datasets were changed.")
            st.rerun()

    # Chat Input Pinned at Bottom
    user_prompt = st.chat_input(
        "Optional: ask about PII, cross-dataset linkage, risk, utility, or PDF export (all cached after first run)..."
    )
    if user_prompt:
        _handle_user_prompt(user_prompt)
        st.rerun()
