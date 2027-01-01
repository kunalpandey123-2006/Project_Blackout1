"""SQLite Assessment History Manager for Project Blackout."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd

from config import DB_PATH


def init_db(db_path: Path | None = None) -> Path:
    path = db_path or DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                assessment_name TEXT NOT NULL,
                datasets_json TEXT NOT NULL,
                total_records INTEGER NOT NULL,
                k_threshold INTEGER NOT NULL,
                orig_risk_score REAL NOT NULL,
                orig_classification TEXT NOT NULL,
                orig_uniqueness_pct REAL NOT NULL,
                orig_min_k INTEGER NOT NULL,
                orig_avg_k REAL NOT NULL,
                orig_linkage_rate REAL NOT NULL,
                mitigated_risk_score REAL,
                mitigated_classification TEXT,
                mitigated_uniqueness_pct REAL,
                mitigated_min_k INTEGER,
                mitigated_avg_k REAL,
                mitigated_linkage_rate REAL,
                risk_reduction_pct REAL,
                utility_retention_pct REAL,
                mitigation_config_json TEXT,
                summary_json TEXT
            )
            """
        )
        conn.commit()
    return path


def save_assessment(
    assessment_name: str,
    datasets: Dict[str, pd.DataFrame],
    orig_risk: Dict[str, Any],
    mit_risk: Optional[Dict[str, Any]] = None,
    utility_results: Optional[Dict[str, Any]] = None,
    mitigation_config: Optional[Dict[str, Any]] = None,
    db_path: Path | None = None,
) -> int:
    """Persist an assessment snapshot (baseline + optional post-mitigation) into SQLite."""
    path = init_db(db_path)
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ds_meta = {name: {"rows": int(len(df)), "cols": int(df.shape[1])} for name, df in datasets.items()}

    o_score = float(orig_risk.get("overall_risk_score", 0.0))
    m_score = float(mit_risk.get("overall_risk_score")) if mit_risk else None
    risk_reduction = (
        round(100.0 * (o_score - m_score) / max(o_score, 0.01), 2)
        if (mit_risk is not None and m_score is not None and o_score > 0)
        else (0.0 if mit_risk is not None else None)
    )
    utility_pct = float(utility_results.get("overall_utility_retention_pct")) if utility_results else None

    summary_payload = {
        "orig_datasets": orig_risk.get("dataset_summary_df", pd.DataFrame()).to_dict(orient="records"),
        "mit_datasets": mit_risk.get("dataset_summary_df", pd.DataFrame()).to_dict(orient="records") if mit_risk else [],
    }

    with sqlite3.connect(path) as conn:
        cur = conn.execute(
            """
            INSERT INTO assessments (
                created_at, assessment_name, datasets_json, total_records, k_threshold,
                orig_risk_score, orig_classification, orig_uniqueness_pct, orig_min_k, orig_avg_k, orig_linkage_rate,
                mitigated_risk_score, mitigated_classification, mitigated_uniqueness_pct, mitigated_min_k, mitigated_avg_k,
                mitigated_linkage_rate, risk_reduction_pct, utility_retention_pct, mitigation_config_json, summary_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created_at,
                assessment_name,
                json.dumps(ds_meta),
                int(orig_risk.get("total_records", 0)),
                int(orig_risk.get("k_threshold", 5)),
                o_score,
                str(orig_risk.get("overall_classification", "Unknown")),
                float(orig_risk.get("overall_uniqueness_pct", 0.0)),
                int(orig_risk.get("overall_min_k", 0)),
                float(orig_risk.get("overall_avg_k", 0.0)),
                float(orig_risk.get("overall_linkage_rate", 0.0)),
                m_score,
                str(mit_risk.get("overall_classification")) if mit_risk else None,
                float(mit_risk.get("overall_uniqueness_pct")) if mit_risk else None,
                int(mit_risk.get("overall_min_k")) if mit_risk else None,
                float(mit_risk.get("overall_avg_k")) if mit_risk else None,
                float(mit_risk.get("overall_linkage_rate")) if mit_risk else None,
                risk_reduction,
                utility_pct,
                json.dumps(mitigation_config or {}),
                json.dumps(summary_payload),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def list_assessments(db_path: Path | None = None) -> pd.DataFrame:
    path = init_db(db_path)
    with sqlite3.connect(path) as conn:
        df = pd.read_sql_query("SELECT * FROM assessments ORDER BY id DESC", conn)
    return df


def get_assessment(assessment_id: int, db_path: Path | None = None) -> Optional[Dict[str, Any]]:
    path = init_db(db_path)
    with sqlite3.connect(path) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM assessments WHERE id = ?", (int(assessment_id),)).fetchone()
    if row is None:
        return None
    record = dict(row)
    record["datasets"] = json.loads(record.pop("datasets_json"))
    record["mitigation_config"] = json.loads(record.pop("mitigation_config_json") or "{}")
    record["summary"] = json.loads(record.pop("summary_json") or "{}")
    return record


def delete_assessment(assessment_id: int, db_path: Path | None = None) -> None:
    path = init_db(db_path)
    with sqlite3.connect(path) as conn:
        conn.execute("DELETE FROM assessments WHERE id = ?", (int(assessment_id),))
        conn.commit()
