"""Mitigation Centre dashboard page."""

from __future__ import annotations

import streamlit as st

from config import DEFAULT_K_THRESHOLD
from dashboard.ui_helpers import (
    render_kpi_card,
    render_page_banner,
    risk_badge_html,
    run_mitigation_pipeline,
)
from modules.mitigation_engine import MitigationConfig


def render() -> None:
    render_page_banner(
        "MITIGATION CENTRE // PRIVACY-PRESERVING TRANSFORMATIONS",
        "Configure Generalization, Suppression, and Anonymization while preserving original datasets intact.",
    )

    datasets = st.session_state.get("datasets", {})
    if not datasets:
        st.warning("Load datasets first in Dataset Management.")
        return

    all_cols = sorted({c for df in datasets.values() for c in df.columns})

    # Preset quick selector
    preset = st.radio(
        "Mitigation Preset Profile",
        ["Balanced Privacy & Utility (Recommended)", "Strict Zero-PII & High k-Anonymity", "Custom Configuration"],
        horizontal=True,
    )

    default_age_bin = 10 if not preset.startswith("Strict") else 15
    default_pin_mask = 3 if not preset.startswith("Strict") else 4
    default_k = int(st.session_state.get("k_threshold", DEFAULT_K_THRESHOLD))
    if preset.startswith("Strict"):
        default_k = max(default_k, 8)

    with st.form("mitigation_form"):
        st.markdown("### 1. Generalization Controls")
        g1, g2, g3, g4 = st.columns(4)
        age_opt = g1.selectbox(
            "Age Grouping (Years)", [0, 5, 10, 15],
            index=[0, 5, 10, 15].index(default_age_bin),
            format_func=lambda x: "Disabled" if x == 0 else f"{x}-Year Bands",
            help="Generalization groups exact ages (e.g., 29) into ranges (e.g., 20-29) so individuals blend into larger cohorts.",
        )
        pin_opt = g2.selectbox(
            "PIN Code Masking", [0, 2, 3, 4],
            index=[0, 2, 3, 4].index(default_pin_mask),
            format_func=lambda x: "Disabled" if x == 0 else f"Mask Last {x} Digits",
            help="Replaces trailing postal digits with '*' (e.g., 411091 -> 411***) to reduce geographic precision.",
        )
        group_cats = g3.checkbox("Group Categorical Taxonomies", value=True, help="Maps granular categories (Transaction, Check-in, Usage) into high-level domains.")
        group_income = g4.checkbox("Group Income Bands", value=preset.startswith("Strict"), help="Combines adjacent income ranges into broader tiers.")

        st.markdown("### 2. Suppression & Rare Attribute Protection")
        s1, s2, s3 = st.columns([1.4, 1.0, 1.2])
        suppress_cols = s1.multiselect("Suppress Additional Columns", all_cols, default=[], help="Drops selected sensitive columns from the anonymized copy.")
        suppress_rare = s2.checkbox("Suppress Rare Combinations (< k)", value=True, help="Masks or removes records whose quasi-identifier group size falls below k.")
        k_val = s2.number_input("Target k-Anonymity Threshold", min_value=2, max_value=30, value=default_k, help="Minimum number of records required in each equivalence class.")
        supp_mode = s3.radio(
            "Rare Record Action",
            ["targeted_mask", "drop_rows"],
            format_func=lambda m: "Targeted QI Cell Masking ('*')" if m == "targeted_mask" else "Remove Rare Records",
            help="Targeted masking retains row counts for analytics; removing rows drops rare records entirely.",
        )

        st.markdown("### 3. Direct Identifier Anonymization")
        a1, a2, a3 = st.columns([1.3, 1.3, 1.4])
        remove_direct = a1.checkbox("Remove Direct Identifiers (Names, Emails, Phones, Addresses)", value=True, help="Strips columns that directly identify individuals.")
        pseudo_ids = a2.checkbox("Replace Account / Local IDs with Synthetic Tokens", value=True, help="Replaces raw IDs with salted non-reversible SHA-256 tokens (ANON-XXXXXXXX).")
        save_hist = a3.checkbox("Save Snapshot to Assessment History (SQLite)", value=True)

        confirm_mit = st.checkbox(
            "I confirm I want to apply these transformations to copies of the active datasets (original files remain untouched).",
            value=False,
        )
        submitted = st.form_submit_button("Apply Mitigation & Recalculate Privacy Risk", type="primary", width="stretch")

    if submitted:
        if not confirm_mit:
            st.warning("Please tick the confirmation checkbox above before applying mitigation.")
            st.stop()
        cfg = MitigationConfig(
            age_bin_size=int(age_opt),
            pin_mask_digits=int(pin_opt),
            group_categoricals=bool(group_cats),
            group_income=bool(group_income),
            remove_direct_pii=bool(remove_direct),
            pseudonymize_identifiers=bool(pseudo_ids),
            suppress_columns=list(suppress_cols),
            suppress_rare_combos=bool(suppress_rare),
            rare_suppression_mode=str(supp_mode),
            k_threshold=int(k_val),
            save_processed=True,
        )
        st.session_state.k_threshold = int(k_val)
        with st.spinner("Applying mitigation algorithms and recalculating cross-dataset linkage & risk..."):
            executed = run_mitigation_pipeline(cfg, save_history=bool(save_hist))
        if executed:
            st.success("Mitigation applied! Original datasets preserved; anonymized outputs saved to `data/anonymized/`.")
            st.rerun()
        else:
            st.info("Already mitigated with these exact settings — showing cached results (nothing regenerated).")

    # Display active mitigation results if available
    mit_res = st.session_state.get("mitigation_results")
    mit_risk = st.session_state.get("mitigated_risk")
    orig_risk = st.session_state.get("baseline_risk")

    if not mit_res or not mit_risk:
        st.info("Configure mitigation settings above and click **Apply Mitigation & Recalculate Privacy Risk**.")
        return

    o_score = orig_risk["overall_risk_score"]
    m_score = mit_risk["overall_risk_score"]
    red_pct = round(100.0 * (o_score - m_score) / max(o_score, 0.01), 2) if o_score > 0 else 0.0

    st.markdown("### Post-Mitigation Security Posture")
    badge = risk_badge_html(mit_risk["overall_classification"])
    st.markdown(f"**Mitigated Classification:** {badge}", unsafe_allow_html=True)
    st.markdown("<div style='height:6px'></div>", unsafe_allow_html=True)

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Mitigated Risk Score", f"{m_score} / 100", f"-{red_pct}% vs original ({o_score})", mit_risk["overall_color"])
    with c2:
        render_kpi_card("Mitigated Uniqueness", f"{mit_risk['overall_uniqueness_pct']}%", f"Original: {orig_risk['overall_uniqueness_pct']}%", "#10B981")
    with c3:
        render_kpi_card("Mitigated Min / Avg k", f"{mit_risk['overall_min_k']} / {mit_risk['overall_avg_k']}", f"Original Min k: {orig_risk['overall_min_k']}", "#3B82F6")
    with c4:
        render_kpi_card("Mitigated Linkage Rate", f"{mit_risk['overall_linkage_rate']}%", f"Original: {orig_risk['overall_linkage_rate']}%", "#8B5CF6")

    st.markdown("#### Transformation Audit Log")
    for entry in mit_res["mitigation_logs"]:
        with st.expander(f"{entry['Dataset']} ({entry['Original_Rows']} → {entry['Mitigated_Rows']} rows | {entry['Original_Cols']} → {entry['Mitigated_Cols']} cols)", expanded=True):
            for act in entry["Actions"]:
                st.markdown(f"- {act}")

    st.markdown("#### Preview Mitigated Datasets (Original Remains Untouched)")
    mit_datasets = mit_res["mitigated_datasets"]
    sel = st.selectbox("Select Anonymized Dataset to Preview", list(mit_datasets.keys()))
    st.dataframe(mit_datasets[sel].head(25), width="stretch", hide_index=True)
