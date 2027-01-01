"""Comprehensive tests for universal data import, intelligent mapping, sample data, and DB connector security."""

from __future__ import annotations

import json
import sqlite3
from io import BytesIO

import pandas as pd

from modules.data_loader import (
    build_column_roles_map,
    build_common_column_map,
    classify_column_role,
    detect_column_mismatches,
    inspect_excel_sheets,
    inspect_sqlite_tables,
    load_excel_sheet,
    load_json_data,
    load_parquet_data,
    load_sqlite_table,
    load_uploaded_csv,
    save_temp_sqlite,
)
from modules.db_connector import _scrub_secret, mask_connection_summary, verify_db_connection
from modules.linkage_engine import run_cross_dataset_linkage
from modules.mitigation_engine import MitigationConfig, apply_mitigation
from modules.pii_detector import detect_pii_across_datasets
from modules.report_generator import generate_pdf_report
from modules.risk_engine import assess_privacy_risk
from modules.sample_data import get_sample_datasets
from modules.utility_analyzer import analyze_data_utility


def test_universal_formats_csv_excel_json_parquet_sqlite(tmp_path):
    base_df = pd.DataFrame(
        {
            "employee_name": ["Alice Test", "Bob Test", "Carol Test", "Bob Test"],
            "email": ["alice@example.org", "bob@example.org", None, "bob@example.org"],
            "age": [29, 34, 41, 34],
            "pin_code": ["411001", "560001", "400001", "560001"],
            "city": ["Pune", "Bengaluru", "Mumbai", "Bengaluru"],
        }
    )

    # 1. CSV
    _, df_csv, prof_csv, _ = load_uploaded_csv(BytesIO(base_df.to_csv(index=False).encode("utf-8")), "test.csv", save_to_uploads=True, upload_dir=tmp_path)
    assert prof_csv["rows"] == 4
    assert prof_csv["missing_values"] == 1
    assert prof_csv["duplicate_rows"] == 1
    assert prof_csv["file_format"] == "CSV (.csv)"

    # 2. Excel (.xlsx) with multiple sheets
    xl_buf = BytesIO()
    with pd.ExcelWriter(xl_buf, engine="openpyxl") as writer:
        base_df.to_excel(writer, sheet_name="HR_Sheet", index=False)
        base_df[["age", "city"]].to_excel(writer, sheet_name="Summary", index=False)
    xl_bytes = xl_buf.getvalue()
    sheets = inspect_excel_sheets(xl_bytes, "workbook.xlsx")
    assert sheets == ["HR_Sheet", "Summary"]
    lbl_xl, df_xl, prof_xl, _ = load_excel_sheet(xl_bytes, "workbook.xlsx", "HR_Sheet", save_to_uploads=True, upload_dir=tmp_path)
    assert lbl_xl == "workbook_HR_Sheet"
    assert len(df_xl) == 4
    assert "HR_Sheet" in prof_xl["file_format"]

    # 3. JSON with nested object flattening
    nested_records = [
        {"employee": {"name": "Alice Test", "email": "alice@example.org"}, "age": 29, "city": "Pune"},
        {"employee": {"name": "Bob Test", "email": "bob@example.org"}, "age": 34, "city": "Bengaluru"},
    ]
    json_bytes = json.dumps({"records": nested_records}).encode("utf-8")
    _, df_json, prof_json, _ = load_json_data(json_bytes, "nested.json", save_to_uploads=True, upload_dir=tmp_path)
    assert len(df_json) == 2
    assert "employee_email" in df_json.columns
    assert prof_json["file_format"] == "JSON (.json)"

    # 4. Parquet
    pq_buf = BytesIO()
    base_df.to_parquet(pq_buf, index=False)
    _, df_pq, prof_pq, _ = load_parquet_data(pq_buf.getvalue(), "records.parquet", save_to_uploads=True, upload_dir=tmp_path)
    assert len(df_pq) == 4
    assert prof_pq["file_format"] == "Parquet (.parquet)"

    # 5. SQLite read-only multi-table import
    db_src = tmp_path / "src.db"
    with sqlite3.connect(db_src) as conn:
        base_df.to_sql("hr_table", conn, index=False)
        base_df[["age", "city", "pin_code"]].to_sql("loc_table", conn, index=False)
    tmp_db = save_temp_sqlite(db_src.read_bytes(), "upload.sqlite", upload_dir=tmp_path)
    tables = inspect_sqlite_tables(tmp_db)
    assert set(tables) == {"hr_table", "loc_table"}
    _, df_sq, prof_sq, _ = load_sqlite_table(tmp_db, "hr_table", source_label="upload.sqlite")
    assert len(df_sq) == 4
    assert "hr_table" in prof_sq["file_format"]


def test_intelligent_role_classification_and_mismatch_warning():
    ds_a = pd.DataFrame(
        {
            "contact_ref": ["a@corp.example", "b@corp.example", "c@corp.example", "d@corp.example"],
            "age": [25, 30, 35, 40],
            "salary": [50000, 60000, 70000, 80000],
            "notes": ["ok", "ok", "ok", "ok"],
        }
    )
    ds_b = pd.DataFrame(
        {
            "contact_ref": [101, 102, 103, 104],  # Same column name, incompatible value type!
            "age": [25, 30, 35, 40],
        }
    )
    role_email, _ = classify_column_role("obscure_col_x", ds_a["contact_ref"])
    assert role_email == "Direct Identifier"
    role_salary, _ = classify_column_role("salary", ds_a["salary"])
    assert role_salary == "Sensitive Attribute"
    role_age, _ = classify_column_role("age", ds_a["age"])
    assert role_age == "Quasi-Identifier"

    roles_map = build_column_roles_map({"A": ds_a, "B": ds_b})
    assert roles_map["A"]["contact_ref"] == "Direct Identifier"

    mismatches = detect_column_mismatches({"A": ds_a, "B": ds_b}, build_common_column_map({"A": ds_a, "B": ds_b}))
    assert any(m["Canonical_Column"] == "contact_ref" for m in mismatches)


def test_sample_datasets_exact_expected_results_and_dynamic_linkage(tmp_path):
    sample_ds, expected = get_sample_datasets(save_to_disk=True, output_dir=tmp_path / "samples")
    assert set(sample_ds.keys()) == {"HR_Employees", "Finance_Employees", "Security_Access"}
    total_missing = sum(int(df.isna().sum().sum()) for df in sample_ds.values())
    assert total_missing == expected["missing_values_total"] == 3

    cmap = build_common_column_map(sample_ds)
    pii = detect_pii_across_datasets(sample_ds)
    link = run_cross_dataset_linkage(sample_ds, column_map=cmap, k_threshold=5)
    risk = assess_privacy_risk(sample_ds, pii, link, column_map=cmap, k_threshold=5)

    assert risk["total_records"] == 72
    assert risk["overall_uniqueness_pct"] == 25.0
    assert risk["overall_min_k"] == 1
    assert not link["exposed_combos_df"].empty
    assert {"Why_Exposed", "Risk_Identified", "Recommended_Mitigation"}.issubset(link["exposed_combos_df"].columns)

    # Verify linkage reacts dynamically when records are modified
    modified_ds = {k: v.copy() for k, v in sample_ds.items()}
    # Drop the 6 unique k=1 rows from Finance_Employees only
    modified_ds["Finance_Employees"] = modified_ds["Finance_Employees"].iloc[6:].reset_index(drop=True)
    link_mod = run_cross_dataset_linkage(modified_ds, column_map=build_common_column_map(modified_ds), k_threshold=5)
    assert link_mod["overall_unique_match_rate"] < link["overall_unique_match_rate"]

    # Apply mitigation & verify recalculation + utility + PDF/CSV outputs
    mit_res = apply_mitigation(sample_ds, pii, MitigationConfig(k_threshold=5, save_processed=True), output_dir=tmp_path / "anon")
    mit_ds = mit_res["mitigated_datasets"]
    mit_cmap = build_common_column_map(mit_ds)
    mit_pii = detect_pii_across_datasets(mit_ds)
    mit_link = run_cross_dataset_linkage(mit_ds, column_map=mit_cmap, k_threshold=5)
    mit_risk = assess_privacy_risk(mit_ds, mit_pii, mit_link, column_map=mit_cmap, k_threshold=5)

    assert mit_risk["overall_risk_score"] < risk["overall_risk_score"]
    assert mit_risk["overall_min_k"] >= expected["expected_post_mitigation_min_k"]
    assert mit_risk["overall_uniqueness_pct"] == expected["expected_post_mitigation_uniqueness_pct"]
    assert "Recommended_Mitigation" in risk["record_risk_tables"]["HR_Employees"].columns

    util = analyze_data_utility(sample_ds, mit_ds)
    assert util["record_retention_pct"] == 100.0
    pdf = generate_pdf_report("Sample Verify", sample_ds, pii, link, risk, mit_res, mit_risk, util, save_to_disk=True, output_dir=tmp_path / "reports")
    assert pdf["pdf_bytes"].startswith(b"%PDF")


def test_db_connector_masks_and_scrubs_secrets():
    summary = mask_connection_summary("PostgreSQL", "db.internal", 5432, "analyst", "corp_db")
    assert "***" in summary and "read-only" in summary
    assert _scrub_secret("Auth failed for superSecret!123 on host", "superSecret!123") == "Auth failed for *** on host"
    ok, msg, _ = verify_db_connection("PostgreSQL", "invalid.local.example", 5432, "analyst", "MyTopSecretPwd!", "corp_db")
    assert ok is False
    assert "MyTopSecretPwd!" not in msg
