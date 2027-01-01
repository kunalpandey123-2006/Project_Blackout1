"""Kaggle Benchmark Dataset Loader & Schema Normalizer for Project Blackout.

Supports the three benchmark dataset directories under ``data/kaggle/``:
- ``adult_census/`` (Adult Census Income benchmark)
- ``ibm_transactions/`` (IBM Credit Card Transactions or IBM AML Transactions)
- ``sparkov_transactions/`` (Sparkov synthetic credit card fraud transactions)

Raw files in ``data/kaggle/`` are never modified. Cleaned/sampled tables are
written to ``data/processed/`` for privacy risk analysis and mitigation.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from config import KAGGLE_DATASET_DIRS, PROCESSED_DIR

DATASET_LABELS = {
    "adult_census": "Adult_Census",
    "ibm_transactions": "IBM_Transactions",
    "sparkov_transactions": "Sparkov_Transactions",
}


def inspect_kaggle_directories(
    dataset_dirs: Optional[Dict[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """Return live file availability summary for each Kaggle dataset folder."""
    dirs = dataset_dirs or KAGGLE_DATASET_DIRS
    status_rows: List[Dict[str, Any]] = []
    for key, folder in dirs.items():
        csv_files = sorted(folder.glob("*.csv")) if folder.exists() else []
        total_mb = round(sum(f.stat().st_size for f in csv_files) / (1024 * 1024), 2)
        status_rows.append(
            {
                "Key": key,
                "Label": DATASET_LABELS.get(key, key),
                "Folder": str(folder),
                "Status": "Ready" if csv_files else "Empty",
                "CSV_Count": len(csv_files),
                "Files": ", ".join(f.name for f in csv_files) if csv_files else "No CSV placed yet",
                "Total_MB": total_mb,
            }
        )
    return status_rows


def save_kaggle_upload(
    dataset_key: str,
    file_obj: Any,
    filename: str,
    dataset_dirs: Optional[Dict[str, Path]] = None,
) -> Path:
    """Persist an uploaded CSV file safely inside data/kaggle/<dataset_key>/."""
    dirs = dataset_dirs or KAGGLE_DATASET_DIRS
    if dataset_key not in dirs:
        raise ValueError(f"Unknown Kaggle dataset key: {dataset_key}")
    target_dir = dirs[dataset_key]
    target_dir.mkdir(parents=True, exist_ok=True)
    safe_name = re.sub(r"[^A-Za-z0-9._\-]+", "_", Path(filename).name).strip()
    if not safe_name.lower().endswith(".csv"):
        safe_name = f"{safe_name}.csv"
    raw_bytes = file_obj.getvalue() if hasattr(file_obj, "getvalue") else file_obj.read()
    if not raw_bytes:
        raise ValueError(f"Uploaded file '{filename}' is empty.")
    out_path = target_dir / safe_name
    out_path.write_bytes(raw_bytes)
    return out_path


def _clean_string_cols(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    for col in out.select_dtypes(include=["object", "string"]).columns:
        out[col] = out[col].astype("string").str.strip()
    return out


def _normalize_postal(series: pd.Series) -> pd.Series:
    return (
        series.astype(str)
        .str.replace(r"\.0$", "", regex=True)
        .str.strip()
        .replace({"nan": None, "None": None, "<NA>": None, "": None})
    )


def _normalize_adult_census(df: pd.DataFrame) -> pd.DataFrame:
    """Normalize Adult Census Income schema into canonical Project Blackout fields."""
    df = _clean_string_cols(df)
    rename_map = {}
    for col in df.columns:
        low = re.sub(r"[\s\.\-]+", "_", col.strip().lower())
        if low == "age":
            rename_map[col] = "Age"
        elif low == "sex":
            rename_map[col] = "Gender"
        elif low == "income":
            rename_map[col] = "Income band"
        elif low == "education":
            rename_map[col] = "Education"
        elif low == "occupation":
            rename_map[col] = "Occupation"
        elif low == "marital_status":
            rename_map[col] = "Marital status"
        elif low == "native_country":
            rename_map[col] = "Native country"
        elif low == "workclass":
            rename_map[col] = "Workclass"
    out = df.rename(columns=rename_map)

    if "Income band" in out.columns:
        out["Income band"] = out["Income band"].astype(str).str.rstrip(".")
    if "Age" in out.columns:
        out["Age"] = pd.to_numeric(out["Age"], errors="coerce").round().astype("Int64")
    if "Record_ID" not in out.columns:
        out.insert(0, "Record_ID", [f"ADC-{i + 1:05d}" for i in range(len(out))])
    return out


def _normalize_ibm_transactions(df: pd.DataFrame) -> pd.DataFrame:
    """Normalize IBM Credit Card or IBM AML synthetic transaction CSVs."""
    df = _clean_string_cols(df)
    cols_low = {re.sub(r"[\s\?\.\-]+", "_", c.strip().lower()).strip("_"): c for c in df.columns}
    out = pd.DataFrame(index=df.index)
    out["Txn_ID"] = [f"IBM-{i + 1:05d}" for i in range(len(df))]

    # Variant A: IBM Credit Card Transactions
    if "user" in cols_low or "merchant_city" in cols_low:
        if "user" in cols_low and "card" in cols_low:
            out["Account reference"] = "ACCT-IBM-" + df[cols_low["user"]].astype(str) + "-" + df[cols_low["card"]].astype(str)
        elif "user" in cols_low:
            out["Account reference"] = "ACCT-IBM-" + df[cols_low["user"]].astype(str)

        if "amount" in cols_low:
            amt_str = df[cols_low["amount"]].astype(str).str.replace(r"[$,\s]", "", regex=True)
            out["Transaction amount"] = pd.to_numeric(amt_str, errors="coerce")
        if "merchant_city" in cols_low:
            out["City"] = df[cols_low["merchant_city"]]
        if "merchant_state" in cols_low:
            out["State"] = df[cols_low["merchant_state"]]
        if "zip" in cols_low:
            out["PIN code"] = _normalize_postal(df[cols_low["zip"]]).map(
                lambda z: z.zfill(5) if isinstance(z, str) and z.isdigit() and len(z) < 5 else z
            )
        if "mcc" in cols_low:
            out["Transaction category"] = "MCC-" + df[cols_low["mcc"]].astype(str).str.replace(r"\.0$", "", regex=True)
        if "use_chip" in cols_low:
            out["Usage patterns"] = df[cols_low["use_chip"]]
        if "is_fraud" in cols_low:
            out["Is_Fraud"] = df[cols_low["is_fraud"]]
        return out

    # Variant B: IBM AML Transactions
    if "account" in cols_low:
        out["Account reference"] = "ACCT-" + df[cols_low["account"]].astype(str)
    if "amount_paid" in cols_low:
        out["Transaction amount"] = pd.to_numeric(df[cols_low["amount_paid"]], errors="coerce")
    elif "amount_received" in cols_low:
        out["Transaction amount"] = pd.to_numeric(df[cols_low["amount_received"]], errors="coerce")
    if "payment_format" in cols_low:
        out["Transaction category"] = df[cols_low["payment_format"]]
    if "payment_currency" in cols_low:
        out["Currency"] = df[cols_low["payment_currency"]]
    if "is_laundering" in cols_low:
        out["Is_Laundering"] = df[cols_low["is_laundering"]]

    # Preserve any unmapped columns only if we didn't extract core fields
    if out.shape[1] <= 1:
        return df
    return out


def _normalize_sparkov_transactions(df: pd.DataFrame) -> pd.DataFrame:
    """Normalize Sparkov synthetic credit card transaction schema."""
    df = _clean_string_cols(df)
    cols_low = {re.sub(r"[\s\.\-]+", "_", c.strip().lower()).strip("_"): c for c in df.columns}
    out = pd.DataFrame(index=df.index)
    out["Txn_ID"] = [f"SPK-{i + 1:05d}" for i in range(len(df))]

    if "cc_num" in cols_low:
        cc_clean = df[cols_low["cc_num"]].astype(str).str.replace(r"\.0$", "", regex=True)
        out["Account reference"] = "ACCT-" + cc_clean
    if "first" in cols_low and "last" in cols_low:
        out["Full_Name"] = df[cols_low["first"]].astype(str) + " " + df[cols_low["last"]].astype(str)
    if "street" in cols_low:
        out["Residential_Address"] = df[cols_low["street"]]
    if "gender" in cols_low:
        g_map = {"M": "Male", "F": "Female", "m": "Male", "f": "Female"}
        out["Gender"] = df[cols_low["gender"]].astype(str).map(lambda x: g_map.get(x, x))
    if "dob" in cols_low:
        dob_dt = pd.to_datetime(df[cols_low["dob"]], errors="coerce")
        if "trans_date_trans_time" in cols_low:
            ref_dt = pd.to_datetime(df[cols_low["trans_date_trans_time"]], errors="coerce").fillna(pd.Timestamp(datetime.now().year, 1, 1))
        else:
            ref_dt = pd.Series(pd.Timestamp(datetime.now().year, 1, 1), index=df.index)
        ages = ((ref_dt - dob_dt).dt.days / 365.25).round()
        out["Age"] = ages.where((ages >= 18) & (ages <= 105), np.nan).astype("Int64")
    if "zip" in cols_low:
        out["PIN code"] = _normalize_postal(df[cols_low["zip"]]).map(
            lambda z: z.zfill(5) if isinstance(z, str) and z.isdigit() and len(z) < 5 else z
        )
    if "city" in cols_low:
        out["City"] = df[cols_low["city"]]
    if "state" in cols_low:
        out["State"] = df[cols_low["state"]]
    if "category" in cols_low:
        out["Transaction category"] = df[cols_low["category"]].astype(str).str.replace("_", " ").str.title()
    if "amt" in cols_low:
        out["Transaction amount"] = pd.to_numeric(df[cols_low["amt"]], errors="coerce")
    if "job" in cols_low:
        out["Occupation"] = df[cols_low["job"]]
    if "is_fraud" in cols_low:
        out["Is_Fraud"] = df[cols_low["is_fraud"]]

    if out.shape[1] <= 1:
        return df
    return out


NORMALIZERS = {
    "adult_census": _normalize_adult_census,
    "ibm_transactions": _normalize_ibm_transactions,
    "sparkov_transactions": _normalize_sparkov_transactions,
}


def load_kaggle_datasets(
    sample_rows: int = 2000,
    save_processed: bool = True,
    dataset_dirs: Optional[Dict[str, Path]] = None,
    processed_dir: Optional[Path] = None,
    selected_keys: Optional[List[str]] = None,
) -> Tuple[Dict[str, pd.DataFrame], List[str]]:
    """Load, sample, normalize, and optionally save Kaggle benchmark datasets.

    Returns ``(loaded_datasets, messages)``.
    """
    dirs = dataset_dirs or KAGGLE_DATASET_DIRS
    target_processed = processed_dir or PROCESSED_DIR
    if save_processed:
        target_processed.mkdir(parents=True, exist_ok=True)

    keys = selected_keys or list(dirs.keys())
    loaded: Dict[str, pd.DataFrame] = {}
    messages: List[str] = []

    for key in keys:
        folder = dirs.get(key)
        if not folder or not folder.exists():
            messages.append(f"{key}: folder not found ({folder}).")
            continue
        csv_files = sorted(folder.glob("*.csv"))
        if not csv_files:
            messages.append(f"{key}: no CSV files found in {folder.name}/.")
            continue

        # Load the first (or largest) CSV file safely capped at sample_rows
        primary_csv = max(csv_files, key=lambda p: p.stat().st_size)
        raw_df = pd.read_csv(primary_csv, nrows=sample_rows if sample_rows > 0 else None, low_memory=False)
        normalizer = NORMALIZERS.get(key)
        norm_df = normalizer(raw_df) if normalizer else raw_df.copy()

        label = DATASET_LABELS.get(key, key)
        loaded[label] = norm_df

        if save_processed:
            out_path = target_processed / f"{key}_processed.csv"
            norm_df.to_csv(out_path, index=False)
            messages.append(f"{label}: loaded {len(norm_df):,} rows from '{primary_csv.name}' -> saved `{out_path.name}`.")
        else:
            messages.append(f"{label}: loaded {len(norm_df):,} rows from '{primary_csv.name}'.")

    return loaded, messages
