"""Cross-Dataset Linkage Engine for Project Blackout.

Detects shared quasi-identifiers across multiple datasets, constructs composite
matching keys, performs exact & rare/unique combination matching, and quantifies
cross-silo re-identification exposure without ever attempting real-person lookup.
"""

from __future__ import annotations

from itertools import combinations
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from config import DEFAULT_K_THRESHOLD, DEFAULT_RARE_THRESHOLD
from modules.data_loader import (
    apply_canonical_view,
    build_common_column_map,
    get_shared_canonical_columns,
)

SUPPRESSED_TOKENS = {"*", "suppressed", "redacted", "nan", "none", ""}


def _valid_key_mask(df: pd.DataFrame, cols: List[str]) -> pd.Series:
    """Exclude rows where any key column is missing or fully suppressed ('*')."""
    mask = pd.Series(True, index=df.index)
    for c in cols:
        s = df[c].astype(str).str.strip()
        mask &= (~df[c].isna()) & (~s.str.lower().isin(SUPPRESSED_TOKENS))
    return mask


def _combo_tuple_series(df: pd.DataFrame, cols: List[str]) -> pd.Series:
    norm_df = df[cols].copy()
    for c in cols:
        norm_df[c] = norm_df[c].astype(str).str.strip().str.replace(r"^(\d+)\.0$", r"\1", regex=True)
    return norm_df.apply(lambda r: " | ".join(r.values), axis=1)


QI_KEY_PRIORITY = [
    "pin_code",
    "city",
    "age",
    "gender",
    "state",
    "income_band",
    "check_in_category",
    "usage_patterns",
    "transaction_category",
    "occupation",
]


def _generate_candidate_keys(shared_cols: List[str], max_key_len: int = 3) -> List[Tuple[str, ...]]:
    """Prioritize high-signal quasi-identifier composite keys, then single shared keys."""
    priority_rank = {col: idx for idx, col in enumerate(QI_KEY_PRIORITY)}
    ordered = sorted(shared_cols, key=lambda c: (priority_rank.get(c, len(QI_KEY_PRIORITY)), c))
    # Avoid bloating combinations with non-QI direct/continuous fields when true QIs exist
    non_qi_auto = {"account_reference", "transaction_amount", "is_fraud", "is_laundering", "txn_id", "record_id", "session_id"}
    qi_only = [c for c in ordered if c not in non_qi_auto]
    use_cols = (qi_only if qi_only else ordered)[:6]
    keys: List[Tuple[str, ...]] = []
    upper = min(max_key_len, len(use_cols))
    for k in range(upper, 0, -1):
        for comb in combinations(use_cols, k):
            keys.append(comb)
    return keys[:18]


def run_cross_dataset_linkage(
    datasets: Dict[str, pd.DataFrame],
    column_map: Optional[Dict[str, Dict[str, str]]] = None,
    k_threshold: int = DEFAULT_K_THRESHOLD,
    rare_threshold: int = DEFAULT_RARE_THRESHOLD,
    custom_key_cols: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Execute cross-dataset linkage across all dataset pairs and global intersections."""
    if len(datasets) < 2:
        return {
            "shared_columns": {},
            "pairwise_df": pd.DataFrame(),
            "exposed_combos_df": pd.DataFrame(),
            "global_chain_stats": {},
            "overall_linkage_match_rate": 0.0,
            "overall_unique_match_rate": 0.0,
            "per_record_match_count": {name: np.zeros(len(df), dtype=float) for name, df in datasets.items()},
        }

    cmap = column_map or build_common_column_map(datasets)
    shared_cols_map = get_shared_canonical_columns(datasets, cmap, exclude_direct_ids=True)
    canon_views = {name: apply_canonical_view(df, cmap[name]) for name, df in datasets.items()}

    ds_names = list(datasets.keys())
    pairwise_records: List[Dict[str, Any]] = []
    exposed_combo_rows: List[Dict[str, Any]] = []

    # Track the tightest (minimum > 0) matched candidate count in any peer dataset per record
    min_peer_candidates: Dict[str, np.ndarray] = {
        name: np.full(len(df), np.inf, dtype=float) for name, df in datasets.items()
    }

    for ds_a, ds_b in combinations(ds_names, 2):
        df_a = canon_views[ds_a]
        df_b = canon_views[ds_b]
        pair_shared = sorted(set(df_a.columns).intersection(df_b.columns).intersection(shared_cols_map.keys()))
        if custom_key_cols:
            filtered = [c for c in custom_key_cols if c in pair_shared]
            if filtered:
                pair_shared = filtered

        if not pair_shared:
            continue

        candidate_keys = _generate_candidate_keys(pair_shared, max_key_len=3)
        # Prefer composite keys (len >= 2) if available, plus best singletons
        for key_cols in candidate_keys:
            key_list = list(key_cols)
            valid_a = _valid_key_mask(df_a, key_list)
            valid_b = _valid_key_mask(df_b, key_list)

            sub_a = df_a.loc[valid_a, key_list].copy()
            sub_b = df_b.loc[valid_b, key_list].copy()
            if sub_a.empty or sub_b.empty:
                continue

            sub_a["_key"] = _combo_tuple_series(sub_a, key_list)
            sub_b["_key"] = _combo_tuple_series(sub_b, key_list)

            counts_a = sub_a["_key"].value_counts()
            counts_b = sub_b["_key"].value_counts()
            common_keys = counts_a.index.intersection(counts_b.index)

            if len(common_keys) == 0:
                matched_a = 0
                matched_b = 0
                unique_1to1 = 0
                small_group = 0
                rare_combos = 0
            else:
                ca_common = counts_a.loc[common_keys]
                cb_common = counts_b.loc[common_keys]

                # Update per-record cross-silo candidate counts only using the richest keys (len >= 2 or only 1 shared col)
                if len(key_list) >= min(2, len(pair_shared)):
                    mapped_b_for_a = sub_a["_key"].map(counts_b).fillna(np.inf).to_numpy(dtype=float)
                    mapped_a_for_b = sub_b["_key"].map(counts_a).fillna(np.inf).to_numpy(dtype=float)
                    idx_a = sub_a.index.to_numpy()
                    idx_b = sub_b.index.to_numpy()
                    min_peer_candidates[ds_a][idx_a] = np.minimum(min_peer_candidates[ds_a][idx_a], mapped_b_for_a)
                    min_peer_candidates[ds_b][idx_b] = np.minimum(min_peer_candidates[ds_b][idx_b], mapped_a_for_b)

                matched_a = int(ca_common.sum())
                matched_b = int(cb_common.sum())

                mask_1to1 = (ca_common == 1) & (cb_common == 1)
                unique_1to1 = int(mask_1to1.sum())

                mask_small = (ca_common < k_threshold) & (cb_common < k_threshold)
                small_group = int(ca_common[mask_small].sum())

                mask_rare = (ca_common <= rare_threshold) & (cb_common <= rare_threshold)
                rare_combos = int(mask_rare.sum())

                # Collect top exposed attribute combinations for inspection
                if len(key_list) >= min(2, len(pair_shared)):
                    risk_df = pd.DataFrame(
                        {
                            "combo": common_keys,
                            "left_cnt": ca_common.values,
                            "right_cnt": cb_common.values,
                        }
                    )
                    risk_df["prob"] = 1.0 / np.maximum(risk_df["left_cnt"], risk_df["right_cnt"])
                    risk_df = risk_df.sort_values(["prob", "left_cnt", "right_cnt"], ascending=[False, True, True]).head(15)
                    for _, rr in risk_df.iterrows():
                        lc = int(rr["left_cnt"])
                        rc = int(rr["right_cnt"])
                        if lc == 1 and rc == 1:
                            exp_type = "Unique 1:1 Re-identification"
                            why_exp = f"Only 1 record in {ds_a} and 1 record in {ds_b} share this exact tuple."
                            risk_id = "High Cross-Dataset Singling-Out Exposure (probabilistic risk, not identity proof)"
                            mit_rec = f"Generalize or mask key attributes ({', '.join(key_list)}) and suppress rare combos (< k={k_threshold})."
                        elif max(lc, rc) <= rare_threshold:
                            exp_type = f"Rare Combination (<= {rare_threshold})"
                            why_exp = f"Small cohort size ({lc} in {ds_a}, {rc} in {ds_b}) narrows candidate set dramatically."
                            risk_id = "Elevated Re-identification Exposure via Rare QI Tuple"
                            mit_rec = f"Coarsen granularity on {', '.join(key_list)} until group sizes reach >= {k_threshold}."
                        else:
                            exp_type = "Group Linkage"
                            why_exp = f"Shared cohort ({lc} in {ds_a}, {rc} in {ds_b}) still links attribute distributions."
                            risk_id = "Group-Level Attribute Linkage Exposure"
                            mit_rec = "Ensure l-diversity over sensitive fields inside this shared cohort."
                        exposed_combo_rows.append(
                            {
                                "Dataset_Pair": f"{ds_a} <-> {ds_b}",
                                "Composite_Key": " + ".join(key_list),
                                "Attribute_Combination": rr["combo"],
                                "Left_Count": lc,
                                "Right_Count": rc,
                                "Reident_Probability": round(float(rr["prob"]), 4),
                                "Exposure_Type": exp_type,
                                "Why_Exposed": why_exp,
                                "Risk_Identified": risk_id,
                                "Recommended_Mitigation": mit_rec,
                            }
                        )

            total_base = max(min(len(df_a), len(df_b)), 1)
            match_rate = round(100.0 * min(matched_a, matched_b) / total_base, 2)
            unique_rate = round(100.0 * unique_1to1 / total_base, 2)

            pairwise_records.append(
                {
                    "Dataset_Pair": f"{ds_a} <-> {ds_b}",
                    "Composite_Key": " + ".join(key_list),
                    "Key_Columns": len(key_list),
                    "Matched_Left": matched_a,
                    "Matched_Right": matched_b,
                    "Unique_1to1_Matches": unique_1to1,
                    "Small_Group_Matches": small_group,
                    "Rare_Combinations": rare_combos,
                    "Linkage_Match_Rate_Pct": match_rate,
                    "Unique_Match_Rate_Pct": unique_rate,
                }
            )

    pairwise_df = pd.DataFrame(pairwise_records)
    if not pairwise_df.empty:
        pairwise_df = pairwise_df.sort_values(
            ["Unique_1to1_Matches", "Key_Columns", "Linkage_Match_Rate_Pct"],
            ascending=[False, False, False],
        ).reset_index(drop=True)

    exposed_combos_df = pd.DataFrame(exposed_combo_rows)
    if not exposed_combos_df.empty:
        exposed_combos_df = (
            exposed_combos_df.drop_duplicates(subset=["Dataset_Pair", "Composite_Key", "Attribute_Combination"])
            .sort_values(["Reident_Probability", "Left_Count", "Right_Count"], ascending=[False, True, True])
            .head(100)
            .reset_index(drop=True)
        )

    # Global 3+ dataset intersection when >= 3 datasets share >= 1 canonical column
    global_chain_stats: Dict[str, Any] = {}
    all_shared = sorted(
        [c for c, ds_list in shared_cols_map.items() if len(ds_list) == len(ds_names)]
    )
    if custom_key_cols:
        custom_all = [c for c in custom_key_cols if c in all_shared]
        if custom_all:
            all_shared = custom_all

    if len(ds_names) >= 3 and all_shared:
        # Use up to 3 global shared columns (e.g., age, pin_code, city)
        chain_cols = all_shared[:3]
        per_ds_counts = []
        for name in ds_names:
            df_c = canon_views[name]
            valid = _valid_key_mask(df_c, chain_cols)
            keys = _combo_tuple_series(df_c.loc[valid, chain_cols], chain_cols)
            per_ds_counts.append(keys.value_counts())

        common_all = per_ds_counts[0].index
        for vc in per_ds_counts[1:]:
            common_all = common_all.intersection(vc.index)

        if len(common_all) > 0:
            counts_matrix = pd.DataFrame({name: vc.reindex(common_all) for name, vc in zip(ds_names, per_ds_counts)})
            unique_all = int((counts_matrix.eq(1).all(axis=1)).sum())
            rare_all = int((counts_matrix.le(rare_threshold).all(axis=1)).sum())
            total_common_tuples = int(len(common_all))
        else:
            unique_all = rare_all = total_common_tuples = 0

        global_chain_stats = {
            "datasets": ds_names,
            "shared_key": " + ".join(chain_cols),
            "common_tuples": total_common_tuples,
            "unique_across_all": unique_all,
            "rare_across_all": rare_all,
        }

    # Overall cross-dataset linkage rate across all records
    total_records = sum(len(df) for df in datasets.values())
    linked_records = 0
    unique_linked_records = 0
    small_group_linked_records = 0
    per_record_clean: Dict[str, np.ndarray] = {}
    for name, arr in min_peer_candidates.items():
        clean_arr = np.where(np.isinf(arr), 0.0, arr)
        per_record_clean[name] = clean_arr
        linked_records += int((clean_arr > 0).sum())
        unique_linked_records += int((clean_arr == 1).sum())
        small_group_linked_records += int(((clean_arr > 0) & (clean_arr < k_threshold)).sum())

    overall_linkage_rate = round(100.0 * small_group_linked_records / max(total_records, 1), 2)
    overall_any_link_rate = round(100.0 * linked_records / max(total_records, 1), 2)
    overall_unique_link_rate = round(100.0 * unique_linked_records / max(total_records, 1), 2)

    return {
        "shared_columns": shared_cols_map,
        "pairwise_df": pairwise_df,
        "exposed_combos_df": exposed_combos_df,
        "global_chain_stats": global_chain_stats,
        "overall_linkage_match_rate": overall_linkage_rate,
        "overall_any_link_rate": overall_any_link_rate,
        "overall_unique_match_rate": overall_unique_link_rate,
        "per_record_match_count": per_record_clean,
    }
