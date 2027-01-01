"""Natural-language intent router for the Project Blackout Chatbot Copilot.

Pure Python (no Streamlit dependency) so intents and dynamic summaries can be
unit tested cleanly with pytest.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from io import BytesIO
from typing import Any, Dict, List, Optional

import pandas as pd


def compute_dataset_fingerprint(
    datasets: Dict[str, pd.DataFrame],
    k_threshold: int = 5,
    l_threshold: int = 2,
    risk_weights: Optional[Dict[str, float]] = None,
    custom_keys: Optional[List[str]] = None,
    column_map: Optional[Dict[str, Dict[str, str]]] = None,
    column_roles: Optional[Dict[str, Dict[str, str]]] = None,
    mit_cfg_dict: Optional[Dict[str, Any]] = None,
) -> str:
    """Compute a deterministic SHA-256 fingerprint over active datasets and privacy settings."""
    hasher = hashlib.sha256()

    for name in sorted(datasets.keys()):
        df = datasets[name]
        hasher.update(f"DS:{name}|shape:{df.shape[0]}x{df.shape[1]}|".encode("utf-8"))
        cols_meta = [(str(c), str(df[c].dtype)) for c in df.columns]
        hasher.update(json.dumps(cols_meta, separators=(",", ":")).encode("utf-8"))
        try:
            row_hashes = pd.util.hash_pandas_object(df, index=True, categorize=False).values.tobytes()
        except TypeError:
            safe_df = df.astype(str)
            row_hashes = pd.util.hash_pandas_object(safe_df, index=True, categorize=False).values.tobytes()
        hasher.update(row_hashes)

    cfg_payload = {
        "k_threshold": int(k_threshold),
        "l_threshold": int(l_threshold),
        "risk_weights": {str(k): round(float(v), 6) for k, v in sorted((risk_weights or {}).items())},
        "custom_keys": sorted(str(k) for k in (custom_keys or [])),
        "column_map": {
            ds: {str(c): str(v) for c, v in sorted(cmap.items())}
            for ds, cmap in sorted((column_map or {}).items())
        },
        "column_roles": {
            ds: {str(c): str(v) for c, v in sorted(rmap.items())}
            for ds, rmap in sorted((column_roles or {}).items())
        },
        "mit_cfg": mit_cfg_dict or {},
    }
    hasher.update(json.dumps(cfg_payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return hasher.hexdigest()


def build_anonymized_zip_bytes(mitigated_datasets: Dict[str, pd.DataFrame]) -> bytes:
    """Bundle all anonymized DataFrames into an in-memory ZIP archive."""
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for ds_name, df in mitigated_datasets.items():
            zf.writestr(f"{ds_name.lower()}_anonymized.csv", df.to_csv(index=False).encode("utf-8"))
    return buf.getvalue()


def classify_copilot_intent(query: str) -> str:
    """Classify a user message into a supported Project Blackout privacy action."""
    q = (query or "").strip().lower()
    if not q:
        return "help"

    if any(k in q for k in ("reset", "clear chat", "new chat", "start over")):
        return "clear_chat"
    if any(k in q for k in ("load sample", "sample data", "demo data", "hr employee", "finance employee", "security access", "test mode", "demo video")):
        return "load_samples"
    if any(k in q for k in ("pdf", "report", "export", "download", "zip", "audit doc")):
        return "report"
    if any(k in q for k in ("before", "after", "compar", "reduction", "delta", "risk drop")):
        return "compare"
    if any(k in q for k in ("utility", "useful", "accuracy", "average age", "transaction amount", "income dist", "category dist", "retention")):
        return "utility"
    if any(k in q for k in ("mitigat", "anonymiz", "protect", "generaliz", "suppress", "mask", "redact", "fix risk", "secure my data", "blackout the")):
        return "mitigate"
    if any(k in q for k in ("link", "correlat", "cross-dataset", "cross dataset", "cross silo", "combine", "composite", "join", "re-identif", "reidentif", "unique combo")):
        return "linkage"
    if any(k in q for k in ("pii", "personal data", "personal info", "email", "phone", "address", "name", "account id", "badge", "sensitive field", "detect")):
        return "pii_scan"
    if any(k in q for k in ("risk", "score", "k-anonym", "k anonym", "l-divers", "l divers", "vulnerable", "expos", "unique record", "how safe")):
        return "risk"
    if any(k in q for k in ("dataset", "upload", "excel", "csv", "sqlite", "parquet", "json", "mysql", "postgres", "preview", "schema", "missing", "duplicate", "column", "format")):
        return "datasets"
    return "help"


def summarize_uploaded_datasets(
    loaded_names: List[str],
    datasets: Dict[str, pd.DataFrame],
    fmt_map: Dict[str, str],
    pii_res: Dict[str, Any],
    link_res: Dict[str, Any],
    risk_res: Dict[str, Any],
) -> str:
    """Create a concise, factual summary after importing files/tables into the chatbot."""
    lines = [
        f"Imported **{len(loaded_names)} dataset(s)** locally (original files remain untouched):",
        "",
    ]
    for name in loaded_names:
        df = datasets[name]
        miss = int(df.isna().sum().sum())
        dups = int(df.duplicated().sum())
        fmt = fmt_map.get(name, "Tabular")
        lines.append(
            f"- **{name}** (`{fmt}`) — `{len(df):,}` rows × `{df.shape[1]}` cols · `{miss:,}` missing · `{dups:,}` duplicates"
        )

    lines.extend(
        [
            "",
            f"**Automatic Baseline Scan Results** (active workspace: `{risk_res['total_datasets']}` datasets, `{risk_res['total_records']:,}` records):",
            f"- **Privacy Risk Score:** `{risk_res['overall_risk_score']} / 100` (**{risk_res['overall_classification']}**)",
            f"- **Uniqueness (`k=1`):** `{risk_res['overall_uniqueness_pct']}%` · **Min `k`:** `{risk_res['overall_min_k']}` · **Avg `k`:** `{risk_res['overall_avg_k']}`",
            f"- **Direct PII Columns Detected:** `{pii_res['direct_pii_columns']}` · **Quasi-ID Columns:** `{pii_res['quasi_id_columns']}`",
            f"- **Narrow Linkage Match Rate:** `{link_res['overall_linkage_match_rate']}%` · **Unique `1:1` Match Rate:** `{link_res['overall_unique_match_rate']}%`",
            "",
            "*Note: Cross-dataset matches indicate probabilistic re-identification exposure risk — not proof of real-world identity.*",
            "Try asking: **`Scan PII`**, **`Check linkage`**, **`Show vulnerable records`**, **`Apply mitigation`**, or **`Export PDF report`**.",
        ]
    )
    return "\n".join(lines)


def summarize_full_auto_pipeline(
    loaded_names: List[str],
    datasets: Dict[str, pd.DataFrame],
    fmt_map: Dict[str, str],
    pii_res: Dict[str, Any],
    link_res: Dict[str, Any],
    orig_risk: Dict[str, Any],
    mit_risk: Dict[str, Any],
    utility_res: Dict[str, Any],
    pdf_path: Optional[str] = None,
    reused: bool = False,
) -> str:
    """Create a complete one-go executive summary after automated end-to-end processing."""
    o_score = float(orig_risk["overall_risk_score"])
    m_score = float(mit_risk["overall_risk_score"])
    red_pct = round(100.0 * (o_score - m_score) / max(o_score, 0.01), 2) if o_score > 0 else 0.0

    if reused:
        header = (
            "**Already Uploaded, Analyzed & Exported (Cached)** — "
            "No files were re-processed and no duplicate PDF or history record was created."
        )
    else:
        header = (
            f"**Full Automated Pipeline Complete in One Go** — Processed **{len(loaded_names)} dataset(s)** "
            "locally (`PII Scan` → `Linkage` → `Risk` → `Mitigation` → `Utility` → `PDF & ZIP` → `History`). "
            "Original datasets remain untouched; results are now cached and will not regenerate."
        )

    pdf_line = f"- **Executive PDF Report:** Saved to `{pdf_path}` (ready to download below)" if pdf_path else "- **Executive PDF Report:** Ready to download below"
    lines = [
        header,
        "",
        f"- **Workspace:** `{orig_risk['total_datasets']}` dataset(s) · `{orig_risk['total_records']:,}` records (`{', '.join(loaded_names)}`)",
        f"- **PII Detection:** `{pii_res['direct_pii_columns']}` direct PII column(s) (`{pii_res['direct_pii_occurrences']:,}` hits) · `{pii_res['quasi_id_columns']}` quasi-identifier column(s)",
        f"- **Cross-Dataset Linkage:** `{link_res['overall_linkage_match_rate']}%` narrow match rate · `{link_res['overall_unique_match_rate']}%` unique `1:1` rate",
        f"- **Privacy Risk Drop:** `{o_score} ({orig_risk['overall_classification']})` → **`{m_score} ({mit_risk['overall_classification']})`** (**`-{red_pct}%`**)",
        f"- **k-Anonymity & Uniqueness:** `min k`: `{orig_risk['overall_min_k']}` → **`{mit_risk['overall_min_k']}`** · `unique (k=1)`: `{orig_risk['overall_uniqueness_pct']}%` → **`{mit_risk['overall_uniqueness_pct']}%`**",
        f"- **Analytical Utility Retained:** **`{utility_res['overall_utility_retention_pct']}%`** (`{utility_res['record_retention_pct']}%` rows kept)",
        pdf_line,
        "",
        "*Note: Cross-dataset matches measure probabilistic re-identification exposure risk — not proof of real-world identity.*",
    ]
    return "\n".join(lines)


def build_welcome_message(datasets: Dict[str, pd.DataFrame], risk_res: Dict[str, Any] | None) -> str:
    """Build the initial greeting shown in the Project Blackout Chatbot landing page."""
    status_line = ""
    if risk_res and datasets:
        status_line = (
            f"\n\n**Active Workspace:** `{risk_res['total_datasets']}` dataset(s) · `{risk_res['total_records']:,}` records · "
            f"Baseline Risk **`{risk_res['overall_risk_score']} / 100 ({risk_res['overall_classification']})`**."
        )
    return (
        "Hello! I am **Blackout Copilot**, your local privacy-risk detection & mitigation assistant "
        "(**INCURSION 2027 · Firewall Zero · FZ-3**).\n\n"
        "**One-Go Automated Pipeline:** Drop your **CSV** (`.csv`), **Excel** (`.xlsx`, `.xls`), **JSON** (`.json`), "
        "**Parquet** (`.parquet`), or **SQLite** (`.db`, `.sqlite`, `.sqlite3`) files below — or click **Load Demo Data**. "
        "I automatically run **PII scanning, cross-dataset linkage, risk scoring, balanced mitigation, utility analysis, "
        "PDF & ZIP exports, and history logging** in one shot, and **cache everything** so it never generates twice!"
        f"{status_line}\n\n"
        "Click **`☰`** in the top-left anytime to open the full multi-page dashboard, read-only **MySQL / PostgreSQL** connector, and **Kaggle** benchmarks."
    )
