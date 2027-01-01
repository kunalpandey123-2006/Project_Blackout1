"""Universal dataset import, validation, smart profiling, and value-aware column mapping.

Supports:
- CSV (.csv)
- Excel (.xlsx, .xls) with worksheet discovery & selection
- JSON (.json) with array/records/wrapper support and nested object flattening
- Parquet (.parquet)
- SQLite (.db, .sqlite, .sqlite3) opened strictly read-only

Security guarantees:
- All processing happens locally inside the workspace.
- Uploaded filenames are sanitized to block path traversal.
- SQLite databases are opened in read-only URI mode (?mode=ro).
- Original files are never overwritten or modified.
"""

from __future__ import annotations

import json
import re
import sqlite3
import uuid
from io import BytesIO
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd

from config import COLUMN_SYNONYMS, UPLOADS_DIR

SUPPORTED_EXTENSIONS = {".csv", ".xlsx", ".xls", ".json", ".parquet", ".db", ".sqlite", ".sqlite3"}

COLUMN_ROLES = [
    "Direct Identifier",
    "Quasi-Identifier",
    "Sensitive Attribute",
    "Non-Sensitive Attribute",
]

EMAIL_VAL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
PHONE_VAL_RE = re.compile(r"^(?:\+91[\-\s]?|0)?[6-9]\d{4}[\-\s]?\d{5}$")
POSTAL_VAL_RE = re.compile(r"^\d{5,6}$")
ACCT_VAL_RE = re.compile(r"^(?:ACCT|ACC|ACNT|BADGE|EMP|IBAN|CARD)[\-_]?\w{3,16}$", re.IGNORECASE)

DIRECT_CANONICALS = {"full_name", "email", "phone_number", "address", "account_reference"}
QUASI_CANONICALS = {"age", "gender", "pin_code", "city", "state", "occupation", "department", "education", "marital_status", "native_country"}
SENSITIVE_CANONICALS = {"income_band", "transaction_amount", "transaction_category", "check_in_category", "usage_patterns"}


def sanitize_dataset_name(raw_name: str) -> str:
    """Create a safe display/file stem without path traversal characters."""
    stem = Path(raw_name).stem
    cleaned = re.sub(r"[^A-Za-z0-9_\- ]+", "_", stem).strip()
    return cleaned or "dataset"


def normalize_column_name(col: str) -> str:
    """Normalize a column name for synonym matching."""
    return re.sub(r"[\s\.\-]+", "_", col.strip().lower()).strip("_")


def infer_canonical_column(col: str) -> str:
    """Map a column name to a canonical identifier if it matches known synonyms."""
    norm = normalize_column_name(col)
    for canonical, variants in COLUMN_SYNONYMS.items():
        if norm == canonical or norm in {normalize_column_name(v) for v in variants}:
            return canonical
    return norm


def _value_signature(series: pd.Series) -> str:
    """Infer a coarse value signature from non-null values to catch semantic mismatches."""
    non_null = series.dropna()
    if non_null.empty:
        return "empty"
    if pd.api.types.is_numeric_dtype(non_null):
        return "numeric"
    if pd.api.types.is_bool_dtype(non_null):
        return "boolean"
    sample = non_null.astype(str).str.strip().head(80)
    if sample.empty:
        return "empty"
    n = len(sample)
    if sum(1 for v in sample if EMAIL_VAL_RE.match(v)) / n >= 0.5:
        return "email"
    if sum(1 for v in sample if PHONE_VAL_RE.match(v)) / n >= 0.5:
        return "phone"
    if sum(1 for v in sample if POSTAL_VAL_RE.match(v.removesuffix(".0"))) / n >= 0.6:
        return "postal_code"
    if sum(1 for v in sample if ACCT_VAL_RE.match(v)) / n >= 0.5:
        return "id_token"
    # Check if strings are mostly numeric
    num_parsed = pd.to_numeric(sample, errors="coerce")
    if num_parsed.notna().mean() >= 0.85:
        return "numeric"
    avg_words = sample.str.split().str.len().mean()
    if avg_words >= 3.0:
        return "free_text"
    return "categorical_text"


def classify_column_role(col: str, series: pd.Series) -> Tuple[str, str]:
    """Classify a column into one of 4 privacy roles using BOTH name hints and actual values."""
    low = normalize_column_name(col)
    canon = infer_canonical_column(col)
    sig = _value_signature(series)
    non_null = series.dropna()
    nunique = int(non_null.nunique()) if len(non_null) else 0
    n_rows = max(len(non_null), 1)
    uniq_ratio = nunique / n_rows

    # Value-driven direct PII checks first (works even with obscure column names!)
    if sig == "email":
        return "Direct Identifier", "Values match email address pattern"
    if sig == "phone":
        return "Direct Identifier", "Values match phone number pattern"
    if sig == "id_token" and uniq_ratio >= 0.5:
        return "Direct Identifier", "High-uniqueness account/badge identifier pattern"

    # Name + schema checks
    if canon in DIRECT_CANONICALS or any(k in low for k in ("email", "phone", "mobile", "ssn", "pan", "aadhaar", "passport", "address", "street", "badge_id", "account_id", "emp_id", "employee_name", "full_name")):
        # Guard against falsely marking a low-cardinality column like "email_verified" (bool) as Direct PII
        if sig in {"boolean"} or nunique <= 2 and any(k in low for k in ("verified", "flag", "has_", "is_")):
            return "Non-Sensitive Attribute", "Binary flag rather than direct identifier"
        return "Direct Identifier", f"Column maps to direct identifier '{canon}'"

    if low.endswith("_id") and uniq_ratio >= 0.7:
        return "Direct Identifier", "Unique record/entity identifier"

    if canon in SENSITIVE_CANONICALS or any(k in low for k in ("salary", "income", "bonus", "medical", "diagnosis", "health", "disease", "credit_score", "expense", "balance", "clearance", "fraud", "laundering")):
        return "Sensitive Attribute", f"Sensitive financial/health/behavioral attribute ('{canon}')"

    if sig == "postal_code" or canon in QUASI_CANONICALS or any(k in low for k in ("age", "gender", "sex", "zip", "pin", "city", "state", "country", "occupation", "job", "dept", "department", "dob", "birth", "marital", "education", "race")):
        return "Quasi-Identifier", f"Indirectly identifying attribute ('{canon}')"

    if sig == "numeric" and uniq_ratio > 0.2:
        return "Sensitive Attribute", "High-cardinality numeric attribute (review sensitivity)"

    if sig == "categorical_text" and 2 <= nunique <= 30:
        return "Quasi-Identifier", "Low-cardinality categorical attribute usable for cohort filtering"

    return "Non-Sensitive Attribute", "No direct PII or strong quasi-identifier pattern detected"


def build_column_roles_map(datasets: Dict[str, pd.DataFrame]) -> Dict[str, Dict[str, str]]:
    """Return {dataset_name: {col_name: privacy_role}} across all loaded datasets."""
    roles: Dict[str, Dict[str, str]] = {}
    for ds_name, df in datasets.items():
        roles[ds_name] = {col: classify_column_role(col, df[col])[0] for col in df.columns}
    return roles


def detect_column_mismatches(
    datasets: Dict[str, pd.DataFrame],
    column_map: Optional[Dict[str, Dict[str, str]]] = None,
) -> List[Dict[str, str]]:
    """Warn when similarly named or identically mapped columns carry incompatible value types."""
    cmap = column_map or build_common_column_map(datasets)
    by_canon: Dict[str, List[Tuple[str, str, str]]] = {}
    for ds_name, df in datasets.items():
        ds_map = cmap.get(ds_name, {})
        for col in df.columns:
            canon = ds_map.get(col, infer_canonical_column(col))
            sig = _value_signature(df[col])
            if sig == "empty":
                continue
            by_canon.setdefault(canon, []).append((ds_name, col, sig))

    warnings: List[Dict[str, str]] = []
    for canon, entries in by_canon.items():
        if len(entries) < 2:
            continue
        sigs = sorted({e[2] for e in entries})
        if len(sigs) > 1:
            detail = "; ".join(f"{ds}.{col} ({sig})" for ds, col, sig in entries)
            warnings.append(
                {
                    "Canonical_Column": canon,
                    "Detected_Types": ", ".join(sigs),
                    "Details": detail,
                    "Advice": "Columns share a name/mapping but hold different value patterns. Verify before linking.",
                }
            )
    return warnings


def _normalize_postal_columns(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    for col in out.columns:
        if infer_canonical_column(col) == "pin_code":
            out[col] = (
                out[col]
                .astype(str)
                .str.replace(r"\.0$", "", regex=True)
                .str.strip()
                .replace({"nan": None, "None": None, "<NA>": None, "": None})
            )
    return out


def infer_column_types(df: pd.DataFrame) -> pd.DataFrame:
    """Classify each column into semantic privacy role & technical data types."""
    rows = []
    n_rows = max(len(df), 1)
    for col in df.columns:
        series = df[col]
        non_null = series.dropna()
        dtype_str = str(series.dtype)
        nunique = int(non_null.nunique()) if len(non_null) else 0
        null_count = int(series.isna().sum())
        null_pct = round(100.0 * null_count / n_rows, 2)
        canonical = infer_canonical_column(col)
        role, reason = classify_column_role(col, series)
        val_sig = _value_signature(series)

        rows.append(
            {
                "Column": col,
                "Canonical_Mapping": canonical,
                "Pandas_Dtype": dtype_str,
                "Value_Pattern": val_sig,
                "Semantic_Type": role,
                "Classification_Reason": reason,
                "Non_Null_Count": int(len(non_null)),
                "Missing_Count": null_count,
                "Missing_Pct": null_pct,
                "Unique_Values": nunique,
            }
        )
    return pd.DataFrame(rows)


def profile_dataset(name: str, df: pd.DataFrame, file_format: str = "CSV") -> Dict[str, Any]:
    """Compute structural quality diagnostics & summary warnings for a single dataset."""
    missing_total = int(df.isna().sum().sum())
    total_cells = max(df.shape[0] * max(df.shape[1], 1), 1)
    duplicate_rows = int(df.duplicated().sum())
    completeness_pct = round(100.0 * (1.0 - missing_total / total_cells), 2)
    col_profile = infer_column_types(df)

    alerts: List[str] = []
    high_null_cols = col_profile[col_profile["Missing_Pct"] >= 20.0]["Column"].tolist() if not col_profile.empty else []
    if high_null_cols:
        alerts.append(f"High missing values (>=20%) in: {', '.join(high_null_cols)}")
    const_cols = col_profile[col_profile["Unique_Values"] <= 1]["Column"].tolist() if not col_profile.empty else []
    if const_cols:
        alerts.append(f"Constant / empty columns: {', '.join(const_cols)}")
    if duplicate_rows > 0:
        alerts.append(f"Contains {duplicate_rows:,} exact duplicate row(s).")

    return {
        "dataset": name,
        "file_format": file_format,
        "rows": int(df.shape[0]),
        "columns": int(df.shape[1]),
        "missing_values": missing_total,
        "missing_pct": round(100.0 * missing_total / total_cells, 2),
        "completeness_pct": completeness_pct,
        "duplicate_rows": duplicate_rows,
        "duplicate_pct": round(100.0 * duplicate_rows / max(len(df), 1), 2),
        "column_names": list(df.columns),
        "quality_alerts": alerts,
        "column_profile": col_profile,
    }


def validate_csv_dataframe(df: pd.DataFrame, filename: str) -> Tuple[bool, List[str]]:
    """Validate an uploaded DataFrame for emptiness, duplicate headers, and minimum viability."""
    issues: List[str] = []
    if df is None or df.empty:
        issues.append(f"'{filename}' has 0 data rows.")
        return False, issues
    if df.shape[1] < 2:
        issues.append(f"'{filename}' must contain at least 2 columns for meaningful privacy analysis.")
    if len(set(df.columns)) != len(df.columns):
        issues.append(f"'{filename}' contains duplicate column headers.")
    if df.dropna(how="all").empty:
        issues.append(f"'{filename}' contains only empty rows.")
        return False, issues
    return len(issues) == 0, issues


def _persist_bytes(raw_bytes: bytes, filename: str, upload_dir: Path | None = None) -> Path:
    target_dir = upload_dir or UPLOADS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    ext = Path(filename).suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(f"Unsupported file format '{ext}'. Supported: {', '.join(sorted(SUPPORTED_EXTENSIONS))}")
    safe_stem = sanitize_dataset_name(filename)
    out_path = target_dir / f"{safe_stem}{ext}"
    out_path.write_bytes(raw_bytes)
    return out_path


def _extract_bytes(file_obj: Any) -> bytes:
    raw = file_obj.getvalue() if hasattr(file_obj, "getvalue") else file_obj.read()
    if not raw:
        raise ValueError("Uploaded file is empty (0 bytes).")
    return raw


def load_uploaded_csv(
    file_obj: Any,
    filename: str,
    save_to_uploads: bool = True,
    upload_dir: Path | None = None,
) -> Tuple[str, pd.DataFrame, Dict[str, Any], List[str]]:
    """Read, validate, and optionally persist an uploaded CSV file."""
    safe_name = sanitize_dataset_name(filename)
    raw_bytes = _extract_bytes(file_obj)
    if save_to_uploads:
        _persist_bytes(raw_bytes, filename, upload_dir)

    df = pd.read_csv(BytesIO(raw_bytes), keep_default_na=True)
    df = _normalize_postal_columns(df)
    valid, issues = validate_csv_dataframe(df, filename)
    if not valid:
        raise ValueError(" ".join(issues))

    prof = profile_dataset(safe_name, df, file_format="CSV (.csv)")
    return safe_name, df, prof, issues


def inspect_excel_sheets(raw_bytes: bytes, filename: str) -> List[str]:
    """Return worksheet names inside an uploaded .xlsx or .xls workbook."""
    ext = Path(filename).suffix.lower()
    engine = "xlrd" if ext == ".xls" else "openpyxl"
    xl = pd.ExcelFile(BytesIO(raw_bytes), engine=engine)
    return list(xl.sheet_names)


def load_excel_sheet(
    raw_bytes: bytes,
    filename: str,
    sheet_name: str,
    save_to_uploads: bool = True,
    upload_dir: Path | None = None,
) -> Tuple[str, pd.DataFrame, Dict[str, Any], List[str]]:
    """Read and validate a specific worksheet from an Excel workbook."""
    ext = Path(filename).suffix.lower()
    engine = "xlrd" if ext == ".xls" else "openpyxl"
    if save_to_uploads:
        _persist_bytes(raw_bytes, filename, upload_dir)

    df = pd.read_excel(BytesIO(raw_bytes), sheet_name=sheet_name, engine=engine)
    df = _normalize_postal_columns(df)
    label = f"{sanitize_dataset_name(filename)}_{sanitize_dataset_name(sheet_name)}"
    valid, issues = validate_csv_dataframe(df, f"{filename}::{sheet_name}")
    if not valid:
        raise ValueError(" ".join(issues))

    prof = profile_dataset(label, df, file_format=f"Excel ({ext} · {sheet_name})")
    return label, df, prof, issues


def load_json_data(
    raw_bytes: bytes,
    filename: str,
    save_to_uploads: bool = True,
    upload_dir: Path | None = None,
) -> Tuple[str, pd.DataFrame, Dict[str, Any], List[str]]:
    """Load JSON arrays, JSON objects, wrapped records dicts, or JSONL; flattens nested objects."""
    if save_to_uploads:
        _persist_bytes(raw_bytes, filename, upload_dir)

    text_content = raw_bytes.decode("utf-8-sig").strip()
    try:
        parsed = json.loads(text_content)
        if isinstance(parsed, list):
            df = pd.json_normalize(parsed, sep="_")
        elif isinstance(parsed, dict):
            # Look for common wrapped record arrays
            list_values = [v for v in parsed.values() if isinstance(v, list) and v and isinstance(v[0], dict)]
            if list_values:
                df = pd.json_normalize(list_values[0], sep="_")
            else:
                df = pd.json_normalize([parsed], sep="_")
        else:
            raise ValueError("JSON root must be an array of objects or an object.")
    except json.JSONDecodeError:
        # Attempt NDJSON / JSON Lines fallback
        df = pd.read_json(BytesIO(raw_bytes), lines=True)
        if df.shape[1] == 1 and df.iloc[:, 0].apply(lambda x: isinstance(x, dict)).any():
            df = pd.json_normalize(df.iloc[:, 0].tolist(), sep="_")

    df = _normalize_postal_columns(df)
    safe_name = sanitize_dataset_name(filename)
    valid, issues = validate_csv_dataframe(df, filename)
    if not valid:
        raise ValueError(" ".join(issues))

    prof = profile_dataset(safe_name, df, file_format="JSON (.json)")
    return safe_name, df, prof, issues


def load_parquet_data(
    raw_bytes: bytes,
    filename: str,
    save_to_uploads: bool = True,
    upload_dir: Path | None = None,
) -> Tuple[str, pd.DataFrame, Dict[str, Any], List[str]]:
    """Load and validate a Parquet dataset via PyArrow."""
    if save_to_uploads:
        _persist_bytes(raw_bytes, filename, upload_dir)

    df = pd.read_parquet(BytesIO(raw_bytes))
    df = _normalize_postal_columns(df)
    safe_name = sanitize_dataset_name(filename)
    valid, issues = validate_csv_dataframe(df, filename)
    if not valid:
        raise ValueError(" ".join(issues))

    prof = profile_dataset(safe_name, df, file_format="Parquet (.parquet)")
    return safe_name, df, prof, issues


def save_temp_sqlite(raw_bytes: bytes, filename: str, upload_dir: Path | None = None) -> Path:
    """Persist an uploaded SQLite database safely under a unique local filename."""
    target_dir = upload_dir or UPLOADS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    ext = Path(filename).suffix.lower()
    if ext not in {".db", ".sqlite", ".sqlite3"}:
        raise ValueError(f"Unsupported SQLite extension '{ext}'.")
    safe_stem = sanitize_dataset_name(filename)
    out_path = target_dir / f"{safe_stem}_{uuid.uuid4().hex[:8]}{ext}"
    out_path.write_bytes(raw_bytes)
    return out_path


def _connect_sqlite_readonly(sqlite_path: Path) -> sqlite3.Connection:
    resolved = sqlite_path.resolve().as_posix()
    return sqlite3.connect(f"file:{resolved}?mode=ro", uri=True)


def inspect_sqlite_tables(sqlite_path: Path) -> List[str]:
    """List user tables inside a SQLite file in read-only mode."""
    with _connect_sqlite_readonly(sqlite_path) as conn:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
    return [str(r[0]) for r in rows]


def load_sqlite_table(
    sqlite_path: Path,
    table_name: str,
    row_limit: int = 50000,
    source_label: Optional[str] = None,
) -> Tuple[str, pd.DataFrame, Dict[str, Any], List[str]]:
    """Load a verified table from a SQLite file strictly in read-only mode."""
    available = set(inspect_sqlite_tables(sqlite_path))
    if table_name not in available:
        raise ValueError(f"Table '{table_name}' does not exist in SQLite file.")
    escaped_tbl = table_name.replace('"', '""')
    lim = max(1, min(int(row_limit), 100000))
    with _connect_sqlite_readonly(sqlite_path) as conn:
        df = pd.read_sql_query(f'SELECT * FROM "{escaped_tbl}" LIMIT {lim}', conn)
    df = _normalize_postal_columns(df)
    base = sanitize_dataset_name(source_label or sqlite_path.stem)
    label = f"{base}_{sanitize_dataset_name(table_name)}"
    valid, issues = validate_csv_dataframe(df, f"{base}::{table_name}")
    if not valid:
        raise ValueError(" ".join(issues))

    prof = profile_dataset(label, df, file_format=f"SQLite ({table_name})")
    return label, df, prof, issues


def build_common_column_map(datasets: Dict[str, pd.DataFrame]) -> Dict[str, Dict[str, str]]:
    """Build automatic per-dataset mapping: {dataset_name: {actual_col: canonical_col}}."""
    mapping: Dict[str, Dict[str, str]] = {}
    for ds_name, df in datasets.items():
        ds_map: Dict[str, str] = {}
        seen_canon: set[str] = set()
        for col in df.columns:
            canon = infer_canonical_column(col)
            if canon in seen_canon:
                canon = normalize_column_name(col)
            seen_canon.add(canon)
            ds_map[col] = canon
        mapping[ds_name] = ds_map
    return mapping


def get_shared_canonical_columns(
    datasets: Dict[str, pd.DataFrame],
    column_map: Optional[Dict[str, Dict[str, str]]] = None,
    exclude_direct_ids: bool = True,
) -> Dict[str, List[str]]:
    """Return {canonical_col: [dataset_names]} for columns present in >= 2 datasets."""
    cmap = column_map or build_common_column_map(datasets)
    presence: Dict[str, List[str]] = {}
    excluded = {"record_id", "txn_id", "session_id", "full_name", "email", "phone_number", "address"}
    for ds_name, col_dict in cmap.items():
        for _actual, canon in col_dict.items():
            if exclude_direct_ids and (canon in excluded or canon.endswith("_id")):
                continue
            presence.setdefault(canon, []).append(ds_name)
    return {c: sorted(set(ds_list)) for c, ds_list in presence.items() if len(set(ds_list)) >= 2}


def apply_canonical_view(
    df: pd.DataFrame,
    ds_map: Dict[str, str],
) -> pd.DataFrame:
    """Return a copy of df with columns renamed to canonical names for cross-dataset operations."""
    return df.rename(columns=ds_map).copy()
