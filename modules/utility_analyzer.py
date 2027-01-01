"""Data Utility Analyzer for Project Blackout.

Measures statistical & analytical usefulness retained after privacy mitigation:
- Average age (using numeric midpoints for generalized age intervals)
- Average transaction amount
- Income band distribution similarity & entropy retention
- Categorical (Transaction & Check-in) distribution retention
- Overall composite analytical utility score (0 - 100%)
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from config import (
    CHECKIN_CATEGORY_TAXONOMY,
    INCOME_BAND_TAXONOMY,
    TRANSACTION_CATEGORY_TAXONOMY,
    USAGE_PATTERN_TAXONOMY,
)
from modules.data_loader import infer_canonical_column

INTERVAL_RE = re.compile(r"^\s*(\d+)\s*-\s*(\d+)\s*$")


def _extract_numeric_age(series: pd.Series) -> pd.Series:
    """Convert raw ages or age-band strings ('20-29' -> 24.5) into floats, skipping '*'."""
    vals: List[float] = []
    for raw in series:
        if pd.isna(raw):
            continue
        s = str(raw).strip()
        if s in {"*", "SUPPRESSED", "nan", "None", ""}:
            continue
        m = INTERVAL_RE.match(s)
        if m:
            lo, hi = float(m.group(1)), float(m.group(2))
            vals.append((lo + hi) / 2.0)
        else:
            try:
                vals.append(float(s))
            except ValueError:
                continue
    return pd.Series(vals, dtype=float)


def _find_canonical_col(datasets: Dict[str, pd.DataFrame], target_canon: str) -> List[Tuple[str, str]]:
    matches: List[Tuple[str, str]] = []
    for ds_name, df in datasets.items():
        for col in df.columns:
            if infer_canonical_column(col) == target_canon:
                matches.append((ds_name, col))
    return matches


def _distribution_retention(
    orig_series: pd.Series,
    mit_series: pd.Series,
    taxonomy: Optional[Dict[str, str]] = None,
) -> Tuple[float, pd.DataFrame]:
    """Compare categorical distributions cleanly even when categories were generalized."""
    o = orig_series.dropna().astype(str)
    m = mit_series.dropna().astype(str)
    m = m[~m.isin({"*", "SUPPRESSED"})]

    if o.empty or m.empty:
        return 0.0, pd.DataFrame(columns=["Category", "Original_Pct", "Mitigated_Pct"])

    # If mitigated uses taxonomy buckets, map original onto the same buckets for apples-to-apples comparison
    if taxonomy:
        mit_vals = set(m.unique())
        tax_targets = set(taxonomy.values()) | {"Other / Grouped"}
        if mit_vals.intersection(tax_targets) and not mit_vals.issubset(set(o.unique())):
            o_aligned = o.map(lambda v: taxonomy.get(v, v))
            # Roll rare values into Other / Grouped if present in mitigated
            if "Other / Grouped" in mit_vals:
                o_aligned = o_aligned.map(lambda v: v if v in mit_vals else "Other / Grouped")
        else:
            o_aligned = o
    else:
        o_aligned = o

    p_orig = o_aligned.value_counts(normalize=True) * 100.0
    p_mit = m.value_counts(normalize=True) * 100.0
    all_cats = sorted(set(p_orig.index).union(p_mit.index))

    comp_df = pd.DataFrame(
        {
            "Category": all_cats,
            "Original_Pct": [round(float(p_orig.get(c, 0.0)), 2) for c in all_cats],
            "Mitigated_Pct": [round(float(p_mit.get(c, 0.0)), 2) for c in all_cats],
        }
    )
    tvd = 0.5 * float((comp_df["Original_Pct"] - comp_df["Mitigated_Pct"]).abs().sum()) / 100.0
    retention = round(max(0.0, (1.0 - tvd) * 100.0), 2)
    return retention, comp_df


def analyze_data_utility(
    original_datasets: Dict[str, pd.DataFrame],
    mitigated_datasets: Dict[str, pd.DataFrame],
) -> Dict[str, Any]:
    """Compare statistical utility before vs after mitigation across all shared measures."""
    retention_scores: List[float] = []

    # 1. Record retention
    orig_rows = sum(len(df) for df in original_datasets.values())
    mit_rows = sum(len(mitigated_datasets.get(k, pd.DataFrame())) for k in original_datasets)
    record_retention_pct = round(100.0 * mit_rows / max(orig_rows, 1), 2)
    retention_scores.append(record_retention_pct)

    # 2. Average Age comparison (across first matching dataset or pooled)
    age_metrics: Dict[str, Any] = {"available": False}
    age_cols = _find_canonical_col(original_datasets, "age")
    if age_cols:
        orig_ages_all = []
        mit_ages_all = []
        for ds_name, col in age_cols:
            if ds_name in mitigated_datasets and col in mitigated_datasets[ds_name].columns:
                orig_ages_all.append(_extract_numeric_age(original_datasets[ds_name][col]))
                mit_ages_all.append(_extract_numeric_age(mitigated_datasets[ds_name][col]))
        if orig_ages_all and mit_ages_all:
            o_age = pd.concat(orig_ages_all, ignore_index=True)
            m_age = pd.concat(mit_ages_all, ignore_index=True)
            if not o_age.empty and not m_age.empty:
                o_mean = float(o_age.mean())
                m_mean = float(m_age.mean())
                diff = m_mean - o_mean
                ret = max(0.0, 100.0 * (1.0 - abs(diff) / max(o_mean, 1.0)))
                age_metrics = {
                    "available": True,
                    "original_mean": round(o_mean, 2),
                    "mitigated_mean": round(m_mean, 2),
                    "abs_diff": round(diff, 2),
                    "retention_pct": round(ret, 2),
                    "usable_records_pct": round(100.0 * len(m_age) / max(len(o_age), 1), 2),
                }
                retention_scores.append(age_metrics["retention_pct"])

    # 3. Average Transaction Amount comparison
    txn_metrics: Dict[str, Any] = {"available": False}
    amt_cols = _find_canonical_col(original_datasets, "transaction_amount")
    if amt_cols:
        ds_name, col = amt_cols[0]
        if ds_name in mitigated_datasets and col in mitigated_datasets[ds_name].columns:
            o_amt = pd.to_numeric(original_datasets[ds_name][col], errors="coerce").dropna()
            m_amt = pd.to_numeric(mitigated_datasets[ds_name][col], errors="coerce").dropna()
            if not o_amt.empty and not m_amt.empty:
                o_mean = float(o_amt.mean())
                m_mean = float(m_amt.mean())
                diff = m_mean - o_mean
                ret = max(0.0, 100.0 * (1.0 - abs(diff) / max(o_mean, 1.0)))
                txn_metrics = {
                    "available": True,
                    "original_mean": round(o_mean, 2),
                    "mitigated_mean": round(m_mean, 2),
                    "abs_diff": round(diff, 2),
                    "retention_pct": round(ret, 2),
                }
                retention_scores.append(txn_metrics["retention_pct"])

    # 4. Income Distribution
    income_metrics: Dict[str, Any] = {"available": False, "comparison_df": pd.DataFrame()}
    inc_cols = _find_canonical_col(original_datasets, "income_band")
    if inc_cols:
        ds_name, col = inc_cols[0]
        if ds_name in mitigated_datasets and col in mitigated_datasets[ds_name].columns:
            ret, comp_df = _distribution_retention(
                original_datasets[ds_name][col],
                mitigated_datasets[ds_name][col],
                taxonomy=INCOME_BAND_TAXONOMY,
            )
            income_metrics = {"available": True, "retention_pct": ret, "comparison_df": comp_df}
            retention_scores.append(ret)

    # 5. Category Distributions (Transaction category, Check-in category, Usage patterns)
    category_comparisons: Dict[str, Dict[str, Any]] = {}
    for canon, tax, label in [
        ("transaction_category", TRANSACTION_CATEGORY_TAXONOMY, "Transaction Category"),
        ("check_in_category", CHECKIN_CATEGORY_TAXONOMY, "Check-in Category"),
        ("usage_patterns", USAGE_PATTERN_TAXONOMY, "Usage Patterns"),
    ]:
        matches = _find_canonical_col(original_datasets, canon)
        if matches:
            ds_name, col = matches[0]
            if ds_name in mitigated_datasets and col in mitigated_datasets[ds_name].columns:
                ret, comp_df = _distribution_retention(
                    original_datasets[ds_name][col],
                    mitigated_datasets[ds_name][col],
                    taxonomy=tax,
                )
                category_comparisons[label] = {"retention_pct": ret, "comparison_df": comp_df}
                retention_scores.append(ret)

    overall_utility = round(float(np.mean(retention_scores)) if retention_scores else 100.0, 2)

    return {
        "overall_utility_retention_pct": overall_utility,
        "record_retention_pct": record_retention_pct,
        "original_rows": orig_rows,
        "mitigated_rows": mit_rows,
        "age_metrics": age_metrics,
        "transaction_amount_metrics": txn_metrics,
        "income_distribution": income_metrics,
        "category_distributions": category_comparisons,
    }
