"""Hybrid Regex + spaCy PII Detection module for Project Blackout."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, Dict, List, Set

import pandas as pd

from config import DEFAULT_QUASI_IDENTIFIERS
from modules.data_loader import infer_canonical_column

# Compiled regex patterns
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+91[\-\s]?|0)?[6-9]\d{4}[\-\s]?\d{5}(?!\d)")
PIN_RE = re.compile(r"^(?:[1-9]\d{5})$")
ZIP5_RE = re.compile(r"^\d{5}$")
ACCOUNT_RE = re.compile(r"\b(?:ACCT|ACC|ACNT|BADGE|EMP|IBAN|CARD)[\-_]?\w{3,16}\b", re.IGNORECASE)
ADDRESS_RE = re.compile(
    r"\b(?:plot|flat|house|sector|road|rd|street|st|lane|ln|avenue|ave|nagar|colony|apt|block)\b",
    re.IGNORECASE,
)

IGNORE_PLACEHOLDERS: Set[str] = {
    "",
    "nan",
    "none",
    "null",
    "redacted",
    "redacted_name",
    "suppressed",
    "*",
    "device session log",
    "n/a",
}


@lru_cache(maxsize=1)
def _get_spacy_nlp():
    """Load spaCy English model if available; gracefully fall back to spaCy blank('en') + EntityRuler."""
    import spacy

    try:
        return spacy.load("en_core_web_sm")
    except Exception:
        nlp = spacy.blank("en")
        ruler = nlp.add_pipe("entity_ruler")
        patterns = [
            {"label": "PERSON", "pattern": [{"IS_TITLE": True, "IS_ALPHA": True}, {"IS_TITLE": True, "IS_ALPHA": True}]},
            {"label": "GPE", "pattern": [{"TEXT": {"IN": ["Pune", "Bengaluru", "Mumbai", "Hyderabad", "Delhi", "Chennai", "Jaipur", "Kochi"]}}]},
        ]
        ruler.add_patterns(patterns)
        return nlp


def _clean_series(series: pd.Series) -> pd.Series:
    s = series.dropna().astype(str).str.strip()
    return s[~s.str.lower().isin(IGNORE_PLACEHOLDERS)]


def _is_anonymized_token(val: str) -> bool:
    return val.upper().startswith(("ANON-", "SYNTH-", "MASKED-"))


def _detect_spacy_names(values: List[str], sample_cap: int = 200) -> int:
    """Estimate PERSON entity matches via spaCy on a representative sample, scaled cleanly."""
    if not values:
        return 0
    nlp = _get_spacy_nlp()
    sample = values[:sample_cap]
    hits = 0
    for doc in nlp.pipe(sample, batch_size=64):
        if any(ent.label_ == "PERSON" for ent in doc.ents):
            hits += 1
        else:
            # Fallback two-word capitalized name heuristic if blank pipeline misses non-title tokens
            txt = doc.text.strip()
            parts = txt.split()
            if len(parts) == 2 and all(p.isalpha() and p[0].isupper() for p in parts):
                hits += 1
    if len(values) <= sample_cap:
        return hits
    return int(round(hits * (len(values) / sample_cap)))


def scan_dataset_pii(dataset_name: str, df: pd.DataFrame) -> List[Dict[str, Any]]:
    """Scan a single DataFrame for Direct Identifiers and Quasi-Identifiers."""
    findings: List[Dict[str, Any]] = []
    n_rows = max(len(df), 1)

    for col in df.columns:
        canon = infer_canonical_column(col)
        cleaned = _clean_series(df[col])
        if cleaned.empty:
            continue

        vals = cleaned.tolist()
        # Exclude generalized/anonymized synthetic reference tokens from direct PII hits
        non_anon_vals = [v for v in vals if not _is_anonymized_token(v)]

        # 1. Email detection
        email_hits = sum(1 for v in non_anon_vals if EMAIL_RE.search(v))
        if email_hits > 0:
            findings.append(
                {
                    "Dataset": dataset_name,
                    "Column": col,
                    "Category": "Emails",
                    "Identifier_Type": "Direct Identifier",
                    "Occurrences": email_hits,
                    "Coverage_Pct": round(100.0 * email_hits / n_rows, 2),
                    "Severity": "Critical",
                    "Method": "Regex",
                }
            )

        # 2. Phone number detection
        phone_hits = sum(1 for v in non_anon_vals if PHONE_RE.search(v))
        if phone_hits > 0:
            findings.append(
                {
                    "Dataset": dataset_name,
                    "Column": col,
                    "Category": "Phone numbers",
                    "Identifier_Type": "Direct Identifier",
                    "Occurrences": phone_hits,
                    "Coverage_Pct": round(100.0 * phone_hits / n_rows, 2),
                    "Severity": "Critical",
                    "Method": "Regex",
                }
            )

        # 3. Account identifier detection
        acct_hits = sum(1 for v in non_anon_vals if ACCOUNT_RE.search(v))
        if acct_hits > 0 or (canon == "account_reference" and len(non_anon_vals) > 0):
            occ = acct_hits if acct_hits > 0 else len(non_anon_vals)
            findings.append(
                {
                    "Dataset": dataset_name,
                    "Column": col,
                    "Category": "Account identifiers",
                    "Identifier_Type": "Direct Identifier",
                    "Occurrences": occ,
                    "Coverage_Pct": round(100.0 * occ / n_rows, 2),
                    "Severity": "Critical",
                    "Method": "Regex + Schema",
                }
            )

        # 4. Address detection
        addr_hits = sum(1 for v in non_anon_vals if ADDRESS_RE.search(v))
        if addr_hits > 0 or (canon == "address" and len(non_anon_vals) > 0):
            occ = addr_hits if addr_hits > 0 else len(non_anon_vals)
            findings.append(
                {
                    "Dataset": dataset_name,
                    "Column": col,
                    "Category": "Addresses",
                    "Identifier_Type": "Direct Identifier",
                    "Occurrences": occ,
                    "Coverage_Pct": round(100.0 * occ / n_rows, 2),
                    "Severity": "High",
                    "Method": "Regex + spaCy NER",
                }
            )

        # 5. Person Name detection (spaCy NER)
        should_check_names = canon in {"full_name"} or any(
            k in col.lower() for k in ("name", "snippet", "note", "contact", "holder")
        )
        if should_check_names and non_anon_vals:
            # Strip phone/email suffixes before checking name entity inside combined snippets
            name_candidates = [v.split("|")[0].strip() for v in non_anon_vals if not EMAIL_RE.fullmatch(v) and not PHONE_RE.fullmatch(v)]
            name_hits = _detect_spacy_names(name_candidates)
            if name_hits > 0:
                findings.append(
                    {
                        "Dataset": dataset_name,
                        "Column": col,
                        "Category": "Names",
                        "Identifier_Type": "Direct Identifier",
                        "Occurrences": min(name_hits, len(non_anon_vals)),
                        "Coverage_Pct": round(100.0 * min(name_hits, len(non_anon_vals)) / n_rows, 2),
                        "Severity": "High",
                        "Method": "spaCy NER",
                    }
                )

        # 6. PIN / Postal code detection (Quasi-Identifier)
        pin_vals = [v.removesuffix(".0") for v in vals]
        # Match 6-digit PINs anywhere or 5-digit postal ZIP codes when column maps to pin_code
        pin_hits = sum(
            1 for v in pin_vals if PIN_RE.match(v) or (canon == "pin_code" and ZIP5_RE.match(v))
        )
        if pin_hits > 0 and (canon == "pin_code" or pin_hits >= max(5, int(0.1 * len(vals)))):
            findings.append(
                {
                    "Dataset": dataset_name,
                    "Column": col,
                    "Category": "PIN codes",
                    "Identifier_Type": "Quasi-Identifier",
                    "Occurrences": pin_hits,
                    "Coverage_Pct": round(100.0 * pin_hits / n_rows, 2),
                    "Severity": "Medium",
                    "Method": "Regex",
                }
            )
        elif canon == "pin_code" and vals:
            # Generalized PINs still act as a coarsened quasi-identifier
            unmasked_ratio = sum(1 for v in vals if "*" not in v)
            if unmasked_ratio == 0:
                findings.append(
                    {
                        "Dataset": dataset_name,
                        "Column": col,
                        "Category": "PIN codes (Generalized)",
                        "Identifier_Type": "Quasi-Identifier",
                        "Occurrences": len(vals),
                        "Coverage_Pct": round(100.0 * len(vals) / n_rows, 2),
                        "Severity": "Low",
                        "Method": "Schema",
                    }
                )

        # 7. Other Quasi-Identifiers (Age, Gender, City, Income, Categories, Patterns)
        if canon in set(DEFAULT_QUASI_IDENTIFIERS) - {"pin_code"}:
            cat_label = col
            is_generalized = any("-" in v and canon == "age" for v in vals[:20])
            sev = "Low" if is_generalized else "Medium"
            findings.append(
                {
                    "Dataset": dataset_name,
                    "Column": col,
                    "Category": cat_label,
                    "Identifier_Type": "Quasi-Identifier",
                    "Occurrences": len(vals),
                    "Coverage_Pct": round(100.0 * len(vals) / n_rows, 2),
                    "Severity": sev,
                    "Method": "Schema / Quasi-ID",
                }
            )

    return findings


def detect_pii_across_datasets(datasets: Dict[str, pd.DataFrame]) -> Dict[str, Any]:
    """Run PII & Quasi-Identifier scan across all loaded datasets."""
    all_findings: List[Dict[str, Any]] = []
    for ds_name, df in datasets.items():
        all_findings.extend(scan_dataset_pii(ds_name, df))

    if all_findings:
        findings_df = pd.DataFrame(all_findings)
    else:
        findings_df = pd.DataFrame(
            columns=["Dataset", "Column", "Category", "Identifier_Type", "Occurrences", "Coverage_Pct", "Severity", "Method"]
        )

    direct_df = findings_df[findings_df["Identifier_Type"] == "Direct Identifier"]
    quasi_df = findings_df[findings_df["Identifier_Type"] == "Quasi-Identifier"]

    dataset_direct_pii_cols: Dict[str, List[str]] = {}
    for ds_name in datasets:
        cols = direct_df[direct_df["Dataset"] == ds_name]["Column"].unique().tolist()
        dataset_direct_pii_cols[ds_name] = cols

    # Compute per-dataset direct PII cell rate (0 to 100) for Risk Engine
    dataset_direct_pii_rate: Dict[str, float] = {}
    for ds_name, df in datasets.items():
        ds_direct = direct_df[direct_df["Dataset"] == ds_name]
        if ds_direct.empty or df.empty:
            dataset_direct_pii_rate[ds_name] = 0.0
        else:
            max_cov = float(ds_direct["Coverage_Pct"].max())
            col_factor = min(1.0, len(ds_direct["Column"].unique()) / 2.0)
            dataset_direct_pii_rate[ds_name] = round(min(100.0, max_cov * (0.6 + 0.4 * col_factor)), 2)

    return {
        "findings_df": findings_df,
        "direct_df": direct_df,
        "quasi_df": quasi_df,
        "total_findings": int(len(findings_df)),
        "direct_pii_columns": int(direct_df[["Dataset", "Column"]].drop_duplicates().shape[0]) if not direct_df.empty else 0,
        "quasi_id_columns": int(quasi_df[["Dataset", "Column"]].drop_duplicates().shape[0]) if not quasi_df.empty else 0,
        "direct_pii_occurrences": int(direct_df["Occurrences"].sum()) if not direct_df.empty else 0,
        "dataset_direct_pii_cols": dataset_direct_pii_cols,
        "dataset_direct_pii_rate": dataset_direct_pii_rate,
    }
