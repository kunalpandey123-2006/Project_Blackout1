"""Privacy Risk Scoring Engine for Project Blackout.

Computes real, data-driven metrics from loaded datasets, PII findings, and
cross-dataset linkage results:
- Uniqueness percentage (k == 1)
- K-anonymity distribution & minimum k
- l-diversity over sensitive attributes
- Cross-dataset linkage match rate
- Record-level & dataset-level risk scores (0 - 100) with transparent explanations
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from config import (
    DEFAULT_K_THRESHOLD,
    DEFAULT_L_THRESHOLD,
    DEFAULT_QUASI_IDENTIFIERS,
    DEFAULT_RISK_WEIGHTS,
    DEFAULT_SENSITIVE_COLUMNS,
    RISK_THRESHOLDS,
)
from modules.data_loader import apply_canonical_view, build_common_column_map


def classify_risk(score: float) -> Tuple[str, str]:
    """Return (label, hex_color) for a 0-100 privacy risk score."""
    s = float(np.clip(score, 0.0, 100.0))
    for low, high, label, color in RISK_THRESHOLDS:
        if low <= s < high:
            return label, color
    return "Critical", "#EF4444"


def _normalize_weights(weights: Optional[Dict[str, float]]) -> Dict[str, float]:
    w = dict(DEFAULT_RISK_WEIGHTS)
    if weights:
        w.update(weights)
    total = sum(max(0.0, float(v)) for v in w.values())
    if total <= 0:
        return dict(DEFAULT_RISK_WEIGHTS)
    return {k: max(0.0, float(v)) / total for k, v in w.items()}


def _pick_sensitive_column(canon_df: pd.DataFrame, qi_cols: List[str]) -> Optional[str]:
    """Select an informative sensitive column not already used as the primary QI."""
    for s_col in DEFAULT_SENSITIVE_COLUMNS:
        if s_col in canon_df.columns and s_col not in qi_cols:
            return s_col
    for s_col in DEFAULT_SENSITIVE_COLUMNS:
        if s_col in canon_df.columns:
            return s_col
    return None


def assess_privacy_risk(
    datasets: Dict[str, pd.DataFrame],
    pii_results: Dict[str, Any],
    linkage_results: Dict[str, Any],
    column_map: Optional[Dict[str, Dict[str, str]]] = None,
    k_threshold: int = DEFAULT_K_THRESHOLD,
    l_threshold: int = DEFAULT_L_THRESHOLD,
    weights: Optional[Dict[str, float]] = None,
    selected_qis: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Calculate comprehensive dataset-level and record-level privacy risks."""
    norm_weights = _normalize_weights(weights)
    cmap = column_map or build_common_column_map(datasets)
    qi_pool = set(selected_qis or DEFAULT_QUASI_IDENTIFIERS)

    per_dataset_summary: List[Dict[str, Any]] = []
    record_risk_tables: Dict[str, pd.DataFrame] = {}
    k_dist_frames: List[pd.DataFrame] = []

    all_record_scores: List[np.ndarray] = []
    all_k_vals: List[np.ndarray] = []
    all_l_vals: List[np.ndarray] = []
    total_vulnerable = 0
    total_records = 0

    direct_pii_rate_map = pii_results.get("dataset_direct_pii_rate", {})
    direct_pii_cols_map = pii_results.get("dataset_direct_pii_cols", {})
    peer_match_map = linkage_results.get("per_record_match_count", {})

    for ds_name, orig_df in datasets.items():
        if orig_df.empty:
            continue
        canon_df = apply_canonical_view(orig_df, cmap[ds_name])
        n = len(canon_df)
        total_records += n

        # Use core demographic/location QIs first if present; fall back to any available QI columns
        core_qis = [c for c in ["age", "gender", "pin_code", "city"] if c in canon_df.columns and c in qi_pool]
        extra_qis = [c for c in canon_df.columns if c in qi_pool and c not in core_qis]
        active_qis = core_qis if len(core_qis) >= 2 else (core_qis + extra_qis)

        if not active_qis:
            # Fallback to non-ID columns
            active_qis = [c for c in canon_df.columns if not c.endswith("_id")][:3]

        # Build equivalence class key; fully suppressed records ('*') still group together cleanly
        key_df = canon_df[active_qis].fillna("MISSING").astype(str)
        eq_key = key_df.apply(lambda r: " | ".join(r.values), axis=1)
        k_series = eq_key.map(eq_key.value_counts()).astype(int)
        k_arr = np.maximum(k_series.to_numpy(), 1)

        # l-diversity on sensitive column
        sens_col = _pick_sensitive_column(canon_df, active_qis)
        if sens_col is not None:
            tmp = pd.DataFrame({"_eq": eq_key, "_sens": canon_df[sens_col].fillna("MISSING").astype(str)})
            l_map = tmp.groupby("_eq")["_sens"].nunique()
            l_arr = eq_key.map(l_map).fillna(1).astype(int).to_numpy()
        else:
            l_arr = np.full(n, max(l_threshold, 2), dtype=int)

        # Component 1: Uniqueness & K-anonymity risk (0-100)
        # Prosecutor risk (100 / k) with small-group uplift when k < k_threshold
        r_k = np.where(
            k_arr == 1,
            100.0,
            np.where(k_arr < k_threshold, np.minimum(95.0, (100.0 / k_arr) + 15.0), 100.0 / k_arr),
        )

        # Component 2: Cross-dataset linkage risk (0-100)
        peer_cnt = peer_match_map.get(ds_name, np.zeros(n, dtype=float))
        if len(peer_cnt) != n:
            peer_cnt = np.zeros(n, dtype=float)
        r_link = np.where(peer_cnt <= 0, 0.0, np.minimum(100.0, 100.0 / np.maximum(peer_cnt, 1.0)))

        # Component 3: Direct PII exposure (0-100)
        pii_rate = float(direct_pii_rate_map.get(ds_name, 0.0))
        r_pii = np.full(n, pii_rate, dtype=float)

        # Component 4: l-diversity penalty (0-100)
        r_l = np.where(l_arr <= 1, 100.0, np.where(l_arr < l_threshold, 60.0, np.maximum(0.0, 30.0 / l_arr)))

        # Weighted composite record risk (0-100)
        record_risk = (
            norm_weights["uniqueness_k"] * r_k
            + norm_weights["cross_linkage"] * r_link
            + norm_weights["direct_pii"] * r_pii
            + norm_weights["l_diversity"] * r_l
        )
        record_risk = np.round(np.clip(record_risk, 0.0, 100.0), 2)

        # Record explanations for vulnerable / all rows (5-part structured explanation)
        pii_cols_list = direct_pii_cols_map.get(ds_name, [])
        explanations: List[str] = []
        recommendations: List[str] = []
        classifications: List[str] = []
        for i in range(n):
            cls_label, _ = classify_risk(float(record_risk[i]))
            classifications.append(cls_label)
            reasons = []
            recs = []
            if k_arr[i] == 1:
                reasons.append(f"Unique (k=1) on [{', '.join(active_qis)}] inside {ds_name}")
                recs.append("Generalize Age/PIN & mask rare QI tuple")
            elif k_arr[i] < k_threshold:
                reasons.append(f"Rare cohort (k={k_arr[i]} < {k_threshold}) on [{', '.join(active_qis)}]")
                recs.append(f"Increase generalization or suppress combos below k={k_threshold}")
            if peer_cnt[i] == 1:
                reasons.append("1:1 cross-dataset linkage exposure (does not prove real identity)")
                recs.append("Break unique composite keys across silos")
            elif 1 < peer_cnt[i] < k_threshold:
                reasons.append(f"Narrow cross-dataset match ({int(peer_cnt[i])} candidates)")
                recs.append("Coarsen shared quasi-identifiers across datasets")
            if pii_cols_list:
                reasons.append(f"Unmasked direct PII ({', '.join(pii_cols_list)})")
                recs.append(f"Remove or pseudonymize {', '.join(pii_cols_list)}")
            if sens_col and l_arr[i] < l_threshold:
                reasons.append(f"Homogeneity risk (l={l_arr[i]} distinct '{sens_col}' values)")
                recs.append(f"Broaden '{sens_col}' buckets or merge small cohorts")
            explanations.append("; ".join(reasons) if reasons else f"Protected cohort (k={k_arr[i]}, l={l_arr[i]})")
            recommendations.append("; ".join(dict.fromkeys(recs)) if recs else "No action required — monitor on new imports")

        is_vulnerable = (record_risk >= 50.0) | (k_arr < k_threshold)
        vuln_count = int(is_vulnerable.sum())
        total_vulnerable += vuln_count

        uniqueness_pct = round(100.0 * float((k_arr == 1).sum()) / n, 2)
        min_k = int(k_arr.min())
        avg_k = round(float(k_arr.mean()), 2)
        min_l = int(l_arr.min())
        avg_l = round(float(l_arr.mean()), 2)
        ds_link_rate = round(100.0 * float(((peer_cnt > 0) & (peer_cnt < k_threshold)).sum()) / n, 2)

        # Dataset-level score: blend mean risk with 90th-percentile exposure tail
        ds_score = round(float(np.clip(0.60 * record_risk.mean() + 0.40 * np.percentile(record_risk, 90), 0.0, 100.0)), 2)
        ds_class, ds_color = classify_risk(ds_score)

        per_dataset_summary.append(
            {
                "Dataset": ds_name,
                "Records": n,
                "Active_QIs": ", ".join(active_qis),
                "Uniqueness_Pct": uniqueness_pct,
                "Min_K": min_k,
                "Avg_K": avg_k,
                "K_Violations_Pct": round(100.0 * float((k_arr < k_threshold).sum()) / n, 2),
                "Min_L": min_l,
                "Avg_L": avg_l,
                "Linkage_Rate_Pct": ds_link_rate,
                "Direct_PII_Rate_Pct": round(pii_rate, 2),
                "Vulnerable_Records": vuln_count,
                "Risk_Score": ds_score,
                "Risk_Classification": ds_class,
                "Risk_Color": ds_color,
            }
        )

        # Build record-level diagnostic table (preserving original display columns + risk columns)
        rec_df = orig_df.copy()
        rec_df["QI_Tuple"] = eq_key.values
        rec_df["k_anonymity"] = k_arr
        rec_df["l_diversity"] = l_arr
        rec_df["Peer_Link_Matches"] = peer_cnt.astype(int)
        rec_df["Risk_Score"] = record_risk
        rec_df["Risk_Level"] = classifications
        rec_df["Risk_Explanation"] = explanations
        rec_df["Recommended_Mitigation"] = recommendations
        record_risk_tables[ds_name] = rec_df

        # K-anonymity bucket distribution
        k_buckets = pd.cut(
            k_arr,
            bins=[0, 1, 4, 9, 1000000],
            labels=["k = 1 (Unique)", "k = 2-4 (High Risk)", "k = 5-9 (Moderate)", "k >= 10 (Strong)"],
        )
        vc = k_buckets.value_counts().reindex(["k = 1 (Unique)", "k = 2-4 (High Risk)", "k = 5-9 (Moderate)", "k >= 10 (Strong)"], fill_value=0)
        for bucket_label, count in vc.items():
            k_dist_frames.append({"Dataset": ds_name, "K_Bucket": str(bucket_label), "Records": int(count)})

        all_record_scores.append(record_risk)
        all_k_vals.append(k_arr)
        all_l_vals.append(l_arr)

    summary_df = pd.DataFrame(per_dataset_summary)
    k_dist_df = pd.DataFrame(k_dist_frames)

    if all_record_scores:
        concat_scores = np.concatenate(all_record_scores)
        concat_k = np.concatenate(all_k_vals)
        concat_l = np.concatenate(all_l_vals)
        overall_score = round(float(np.clip(0.60 * concat_scores.mean() + 0.40 * np.percentile(concat_scores, 90), 0.0, 100.0)), 2)
        overall_uniqueness = round(100.0 * float((concat_k == 1).sum()) / len(concat_k), 2)
        overall_min_k = int(concat_k.min())
        overall_avg_k = round(float(concat_k.mean()), 2)
        overall_min_l = int(concat_l.min())
        overall_avg_l = round(float(concat_l.mean()), 2)
        risk_levels_series = pd.Series([classify_risk(float(s))[0] for s in concat_scores])
        risk_dist_df = (
            risk_levels_series.value_counts()
            .reindex(["Low", "Medium", "High", "Critical"], fill_value=0)
            .rename_axis("Risk_Level")
            .reset_index(name="Records")
        )
    else:
        overall_score = 0.0
        overall_uniqueness = 0.0
        overall_min_k = 0
        overall_avg_k = 0.0
        overall_min_l = 0
        overall_avg_l = 0.0
        risk_dist_df = pd.DataFrame({"Risk_Level": ["Low", "Medium", "High", "Critical"], "Records": [0, 0, 0, 0]})

    overall_class, overall_color = classify_risk(overall_score)

    return {
        "total_datasets": len(summary_df),
        "total_records": total_records,
        "vulnerable_records": total_vulnerable,
        "overall_risk_score": overall_score,
        "overall_classification": overall_class,
        "overall_color": overall_color,
        "overall_uniqueness_pct": overall_uniqueness,
        "overall_min_k": overall_min_k,
        "overall_avg_k": overall_avg_k,
        "overall_min_l": overall_min_l,
        "overall_avg_l": overall_avg_l,
        "overall_linkage_rate": float(linkage_results.get("overall_linkage_match_rate", 0.0)),
        "overall_unique_link_rate": float(linkage_results.get("overall_unique_match_rate", 0.0)),
        "weights_used": norm_weights,
        "k_threshold": k_threshold,
        "l_threshold": l_threshold,
        "dataset_summary_df": summary_df,
        "k_distribution_df": k_dist_df,
        "risk_distribution_df": risk_dist_df,
        "record_risk_tables": record_risk_tables,
    }
