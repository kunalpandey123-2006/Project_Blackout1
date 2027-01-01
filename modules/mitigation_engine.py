"""Privacy Mitigation Engine for Project Blackout.

Applies configurable Generalization, Suppression, and Anonymization algorithms
while strictly preserving original datasets untouched.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd

from config import (
    ANONYMIZED_DIR,
    CHECKIN_CATEGORY_TAXONOMY,
    DEFAULT_K_THRESHOLD,
    DEFAULT_QUASI_IDENTIFIERS,
    INCOME_BAND_TAXONOMY,
    TRANSACTION_CATEGORY_TAXONOMY,
    USAGE_PATTERN_TAXONOMY,
)
from modules.data_loader import infer_canonical_column


@dataclass
class MitigationConfig:
    age_bin_size: int = 10               # 0 = off, else 5, 10, 15
    pin_mask_digits: int = 3             # 0 = off, else 2, 3, 4
    group_categoricals: bool = True
    group_income: bool = False           # Optional coarsening of Income band
    remove_direct_pii: bool = True
    pseudonymize_identifiers: bool = True
    suppress_columns: List[str] = field(default_factory=list)
    suppress_rare_combos: bool = True
    rare_suppression_mode: str = "targeted_mask"  # "targeted_mask" or "drop_rows"
    k_threshold: int = DEFAULT_K_THRESHOLD
    salt: str = "blackout_incursion_2027"
    save_processed: bool = True


def _generalize_age_series(series: pd.Series, bin_size: int) -> pd.Series:
    if bin_size <= 0:
        return series
    nums = pd.to_numeric(series, errors="coerce")
    result = series.astype(object).copy()
    valid = nums.notna()
    lower = (np.floor(nums[valid] / bin_size) * bin_size).astype(int)
    upper = lower + bin_size - 1
    result.loc[valid] = [f"{int(lo)}-{int(hi)}" for lo, hi in zip(lower, upper)]
    return result


def _generalize_pin_series(series: pd.Series, mask_digits: int) -> pd.Series:
    if mask_digits <= 0:
        return series
    s = series.astype(str).str.replace(r"\.0$", "", regex=True).str.strip()

    def mask_pin(val: str) -> str:
        if val.lower() in {"nan", "none", ""}:
            return val
        if "*" in val:
            return val
        if len(val) <= mask_digits:
            return "*" * len(val)
        keep = len(val) - mask_digits
        return val[:keep] + ("*" * mask_digits)

    return s.map(mask_pin)


def _apply_taxonomy(series: pd.Series, taxonomy: Dict[str, str], min_freq: int = 8) -> pd.Series:
    mapped = series.astype(str).map(lambda v: taxonomy.get(v, v))
    vc = mapped.value_counts()
    rare_vals = set(vc[vc < min_freq].index)
    if rare_vals:
        mapped = mapped.map(lambda v: "Other / Grouped" if v in rare_vals else v)
    return mapped


def _pseudonymize_series(series: pd.Series, salt: str, prefix: str = "ANON") -> pd.Series:
    def hash_val(val: Any) -> Any:
        if pd.isna(val):
            return val
        txt = str(val).strip()
        if not txt or txt.lower() in {"nan", "none"}:
            return val
        digest = hashlib.sha256(f"{salt}::{txt}".encode("utf-8")).hexdigest()[:8].upper()
        return f"{prefix}-{digest}"

    return series.map(hash_val)


def apply_mitigation(
    datasets: Dict[str, pd.DataFrame],
    pii_results: Dict[str, Any],
    config: Optional[MitigationConfig] = None,
    output_dir: Path | None = None,
) -> Dict[str, Any]:
    """Apply configured privacy mitigation transforms to copies of all datasets."""
    cfg = config or MitigationConfig()
    direct_pii_map = pii_results.get("dataset_direct_pii_cols", {})

    mitigated_datasets: Dict[str, pd.DataFrame] = {}
    mitigation_logs: List[Dict[str, Any]] = []
    saved_paths: Dict[str, str] = {}

    target_dir = output_dir or ANONYMIZED_DIR
    if cfg.save_processed:
        target_dir.mkdir(parents=True, exist_ok=True)

    for ds_name, orig_df in datasets.items():
        # Always operate on a fresh copy so original dataset remains untouched
        df = orig_df.copy()
        actions: List[str] = []

        # 1. Remove user-specified sensitive columns
        user_drop = [c for c in cfg.suppress_columns if c in df.columns]
        if user_drop:
            df = df.drop(columns=user_drop)
            actions.append(f"Suppressed selected columns: {', '.join(user_drop)}")

        # 2. Direct PII removal / synthetic reference pseudonymization
        detected_direct = direct_pii_map.get(ds_name, [])
        cols_to_drop: List[str] = []
        cols_to_pseudo: List[str] = []

        for col in list(df.columns):
            canon = infer_canonical_column(col)
            if canon == "account_reference" or col.lower().endswith("_id"):
                if cfg.pseudonymize_identifiers:
                    cols_to_pseudo.append(col)
                elif cfg.remove_direct_pii and col in detected_direct:
                    cols_to_drop.append(col)
            elif cfg.remove_direct_pii and (
                col in detected_direct or canon in {"full_name", "email", "phone_number", "address"}
            ):
                cols_to_drop.append(col)

        if cols_to_drop:
            df = df.drop(columns=cols_to_drop)
            actions.append(f"Removed direct PII columns: {', '.join(cols_to_drop)}")

        if cols_to_pseudo:
            for col in cols_to_pseudo:
                df[col] = _pseudonymize_series(df[col], cfg.salt, prefix="ANON")
            actions.append(f"Replaced identifiers with synthetic tokens: {', '.join(cols_to_pseudo)}")

        # 3. Generalization (Age grouping, PIN masking, Categorical taxonomies)
        for col in list(df.columns):
            canon = infer_canonical_column(col)
            if canon == "age" and cfg.age_bin_size > 0:
                df[col] = _generalize_age_series(df[col], cfg.age_bin_size)
                actions.append(f"Generalized '{col}' into {cfg.age_bin_size}-year age bands")
            elif canon == "pin_code" and cfg.pin_mask_digits > 0:
                df[col] = _generalize_pin_series(df[col], cfg.pin_mask_digits)
                actions.append(f"Masked last {cfg.pin_mask_digits} digits of '{col}'")
            elif cfg.group_categoricals:
                if canon == "transaction_category":
                    df[col] = _apply_taxonomy(df[col], TRANSACTION_CATEGORY_TAXONOMY)
                    actions.append(f"Grouped '{col}' into high-level spend domains")
                elif canon == "check_in_category":
                    df[col] = _apply_taxonomy(df[col], CHECKIN_CATEGORY_TAXONOMY)
                    actions.append(f"Grouped '{col}' into venue domains")
                elif canon == "usage_patterns":
                    df[col] = _apply_taxonomy(df[col], USAGE_PATTERN_TAXONOMY)
                    actions.append(f"Grouped '{col}' into behavioral cohorts")
                elif canon == "income_band" and cfg.group_income:
                    df[col] = _apply_taxonomy(df[col], INCOME_BAND_TAXONOMY)
                    actions.append(f"Grouped '{col}' into broader income tiers")

        # 4. Suppress rare attribute combinations failing k_threshold
        suppressed_count = 0
        if cfg.suppress_rare_combos and cfg.k_threshold > 1 and not df.empty:
            qi_cols = [c for c in df.columns if infer_canonical_column(c) in set(DEFAULT_QUASI_IDENTIFIERS)]
            core_qis = [c for c in qi_cols if infer_canonical_column(c) in {"age", "gender", "pin_code", "city"}]
            active_qis = core_qis if len(core_qis) >= 2 else qi_cols

            if active_qis:
                eq_keys = df[active_qis].fillna("MISSING").astype(str).apply(lambda r: " | ".join(r.values), axis=1)
                counts = eq_keys.map(eq_keys.value_counts())
                rare_mask = counts < cfg.k_threshold
                suppressed_count = int(rare_mask.sum())

                if suppressed_count > 0:
                    if cfg.rare_suppression_mode == "drop_rows":
                        df = df.loc[~rare_mask].reset_index(drop=True)
                        actions.append(f"Suppressed (removed) {suppressed_count} rare records with k < {cfg.k_threshold}")
                    else:
                        # Targeted suppression of the most identifying QI columns (pin_code / age) so analytic fields survive
                        mask_targets = [
                            c for c in active_qis if infer_canonical_column(c) in {"pin_code", "age"}
                        ] or active_qis
                        for mc in mask_targets:
                            df.loc[rare_mask, mc] = "*"
                        # Check if residual classes still fail k_threshold and mask all active_qis for remaining rare rows
                        eq_keys_2 = df[active_qis].fillna("MISSING").astype(str).apply(lambda r: " | ".join(r.values), axis=1)
                        counts_2 = eq_keys_2.map(eq_keys_2.value_counts())
                        rem_mask = counts_2 < cfg.k_threshold
                        if rem_mask.any():
                            for mc in active_qis:
                                df.loc[rem_mask, mc] = "*"
                        actions.append(
                            f"Masked rare QI combinations on {suppressed_count} records (< k={cfg.k_threshold}) using '*'"
                        )

        mitigated_datasets[ds_name] = df
        mitigation_logs.append(
            {
                "Dataset": ds_name,
                "Original_Rows": int(len(orig_df)),
                "Mitigated_Rows": int(len(df)),
                "Original_Cols": int(orig_df.shape[1]),
                "Mitigated_Cols": int(df.shape[1]),
                "Rare_Records_Mitigated": suppressed_count,
                "Actions": actions or ["No transformations applied"],
            }
        )

        if cfg.save_processed:
            out_path = target_dir / f"{ds_name.lower()}_anonymized.csv"
            df.to_csv(out_path, index=False)
            saved_paths[ds_name] = str(out_path)

    return {
        "mitigated_datasets": mitigated_datasets,
        "mitigation_logs": mitigation_logs,
        "saved_paths": saved_paths,
        "config": cfg,
    }
