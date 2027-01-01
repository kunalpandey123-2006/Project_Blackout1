"""Cross-Dataset Linkage dashboard page."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from config import DEFAULT_K_THRESHOLD, DEFAULT_RARE_THRESHOLD
from dashboard.ui_helpers import render_kpi_card, render_page_banner, style_plotly_fig
from modules.data_loader import get_shared_canonical_columns
from modules.linkage_engine import run_cross_dataset_linkage


def render() -> None:
    render_page_banner(
        "CROSS-DATASET LINKAGE // MULTI-SILO CORRELATION ENGINE",
        "Identifies shared columns, composite keys, exact matches, rare combinations, and unique 1:1 re-identification paths.",
    )

    datasets = st.session_state.get("datasets", {})
    if len(datasets) < 2:
        st.warning("At least 2 datasets are required for cross-dataset linkage analysis.")
        return

    cmap = st.session_state.get("column_map")
    shared = get_shared_canonical_columns(datasets, cmap, exclude_direct_ids=True)

    with st.expander("Linkage Engine Configuration", expanded=True):
        c1, c2, c3 = st.columns([1.2, 1.2, 2.2])
        rare_thresh = c1.number_input("Rare Combination Threshold (count ≤)", min_value=1, max_value=10, value=DEFAULT_RARE_THRESHOLD)
        k_thresh = c2.number_input("Target k-Anonymity", min_value=2, max_value=25, value=int(st.session_state.get("k_threshold", DEFAULT_K_THRESHOLD)))
        selected_keys = c3.multiselect("Shared Quasi-Identifiers to Correlate", sorted(shared.keys()), default=sorted(shared.keys()))
        run_btn = st.button("Execute Cross-Dataset Linkage", type="primary")

    if run_btn or "baseline_linkage" not in st.session_state:
        link_res = run_cross_dataset_linkage(
            datasets,
            column_map=cmap,
            k_threshold=int(k_thresh),
            rare_threshold=int(rare_thresh),
            custom_key_cols=selected_keys or None,
        )
        st.session_state.baseline_linkage = link_res
    else:
        link_res = st.session_state.baseline_linkage

    pairwise_df = link_res["pairwise_df"]
    exposed_df = link_res["exposed_combos_df"]
    chain = link_res.get("global_chain_stats", {})

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Shared QI Columns", str(len(link_res["shared_columns"])), ", ".join(sorted(link_res["shared_columns"].keys())) or "None", "#3B82F6")
    with k2:
        render_kpi_card("Narrow Match Rate", f"{link_res['overall_linkage_match_rate']}%", f"Records matched in < k={int(k_thresh)} group", "#EF4444")
    with k3:
        render_kpi_card("Unique 1:1 Match Rate", f"{link_res['overall_unique_match_rate']}%", "Direct single-candidate links", "#F97316")
    with k4:
        chain_val = str(chain.get("unique_across_all", 0)) if chain else "N/A"
        chain_sub = f"Key: {chain.get('shared_key', 'None')}" if chain else "Need 3+ shared silos"
        render_kpi_card("3-Silo Unique Chains", chain_val, chain_sub, "#8B5CF6")

    st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)

    if pairwise_df.empty:
        st.info("No matching composite keys found across dataset pairs.")
        return

    ch1, ch2 = st.columns(2)
    with ch1:
        fig_u = px.bar(
            pairwise_df,
            x="Composite_Key",
            y="Unique_1to1_Matches",
            color="Dataset_Pair",
            barmode="group",
            color_discrete_sequence=["#EF4444", "#8B5CF6", "#3B82F6", "#06B6D4"],
        )
        st.plotly_chart(style_plotly_fig(fig_u, "Unique 1:1 Re-Identification Matches by Composite Key"), width="stretch")

    with ch2:
        fig_r = px.bar(
            pairwise_df,
            x="Composite_Key",
            y="Rare_Combinations",
            color="Dataset_Pair",
            barmode="group",
            color_discrete_sequence=["#F59E0B", "#06B6D4", "#8B5CF6", "#10B981"],
        )
        st.plotly_chart(style_plotly_fig(fig_r, f"Rare Attribute Combinations (Count ≤ {int(rare_thresh)})"), width="stretch")

    st.markdown("### Pairwise Composite Key Matching Statistics")
    st.dataframe(pairwise_df, width="stretch", hide_index=True)

    st.markdown("### Exposed Attribute Combinations Driving Privacy Risk")
    st.caption(
        "Explains which attributes created the risk, which datasets linked, why the combination is unique/rare, "
        "and recommended mitigation. **Note:** Matching records indicates probabilistic exposure risk — it does not prove real-world identity."
    )
    if not exposed_df.empty:
        st.dataframe(exposed_df, width="stretch", hide_index=True)
    else:
        st.success("Zero high-risk attribute combinations found under current keys.")
