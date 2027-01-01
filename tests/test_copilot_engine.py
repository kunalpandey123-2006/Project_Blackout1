"""Unit tests for the Project Blackout Copilot intent router, fingerprinting, and auto-pipeline."""

from __future__ import annotations

import zipfile
from io import BytesIO
from unittest.mock import MagicMock, patch

import pandas as pd

from modules.copilot_engine import (
    build_anonymized_zip_bytes,
    build_welcome_message,
    classify_copilot_intent,
    compute_dataset_fingerprint,
    summarize_full_auto_pipeline,
    summarize_uploaded_datasets,
)
from modules.data_loader import build_common_column_map
from modules.linkage_engine import run_cross_dataset_linkage
from modules.mitigation_engine import MitigationConfig, apply_mitigation
from modules.pii_detector import detect_pii_across_datasets
from modules.risk_engine import assess_privacy_risk
from modules.sample_data import get_sample_datasets
from modules.utility_analyzer import analyze_data_utility


def test_copilot_intent_classification():
    assert classify_copilot_intent("Scan for PII and emails") == "pii_scan"
    assert classify_copilot_intent("Can these datasets be linked across silos?") == "linkage"
    assert classify_copilot_intent("What is my privacy risk score?") == "risk"
    assert classify_copilot_intent("Please anonymize and mitigate my data") == "mitigate"
    assert classify_copilot_intent("Compare before and after reduction") == "compare"
    assert classify_copilot_intent("How much analytical utility was kept?") == "utility"
    assert classify_copilot_intent("Generate PDF report") == "report"
    assert classify_copilot_intent("Load sample data for demo video") == "load_samples"
    assert classify_copilot_intent("Show uploaded Excel datasets") == "datasets"
    assert classify_copilot_intent("clear chat") == "clear_chat"
    assert classify_copilot_intent("hello there") == "help"


def test_copilot_welcome_and_upload_summary():
    ds, _ = get_sample_datasets(save_to_disk=False)
    cmap = build_common_column_map(ds)
    pii = detect_pii_across_datasets(ds)
    link = run_cross_dataset_linkage(ds, column_map=cmap, k_threshold=5)
    risk = assess_privacy_risk(ds, pii, link, column_map=cmap, k_threshold=5)

    welcome = build_welcome_message(ds, risk)
    assert "Blackout Copilot" in welcome
    assert "CSV" in welcome and "Excel" in welcome and "SQLite" in welcome and "Parquet" in welcome
    assert "One-Go Automated Pipeline" in welcome
    assert "☰" in welcome

    summary = summarize_uploaded_datasets(
        list(ds.keys()),
        ds,
        {k: "Sample CSV" for k in ds},
        pii,
        link,
        risk,
    )
    assert "HR_Employees" in summary
    assert str(risk["overall_risk_score"]) in summary
    assert "probabilistic re-identification exposure risk" in summary


def test_dataset_fingerprint_determinism_and_sensitivity():
    ds_a = {
        "Alpha": pd.DataFrame({"Age": [25, 30], "City": ["Pune", None]}),
        "Beta": pd.DataFrame({"Age": [25, 30], "Income": ["Low", "High"]}),
    }
    # Reversed dict key order + copied frames must yield identical fingerprint
    ds_b = {"Beta": ds_a["Beta"].copy(), "Alpha": ds_a["Alpha"].copy()}

    fp1 = compute_dataset_fingerprint(ds_a, k_threshold=5, mit_cfg_dict={"age_bin_size": 10})
    fp2 = compute_dataset_fingerprint(ds_b, k_threshold=5, mit_cfg_dict={"age_bin_size": 10})
    assert fp1 == fp2

    # Mutating a single cell must change the fingerprint
    ds_changed = {"Alpha": ds_a["Alpha"].copy(), "Beta": ds_a["Beta"].copy()}
    ds_changed["Alpha"].loc[0, "Age"] = 26
    assert compute_dataset_fingerprint(ds_changed, k_threshold=5, mit_cfg_dict={"age_bin_size": 10}) != fp1

    # Changing config must change the fingerprint
    assert compute_dataset_fingerprint(ds_a, k_threshold=8, mit_cfg_dict={"age_bin_size": 10}) != fp1
    assert compute_dataset_fingerprint(ds_a, k_threshold=5, mit_cfg_dict={"age_bin_size": 15}) != fp1

    # Unhashable nested object fallback must succeed without raising TypeError
    ds_nested = {"Nested": pd.DataFrame({"Meta": [{"a": 1}, {"b": 2}]})}
    assert len(compute_dataset_fingerprint(ds_nested)) == 64


def test_zip_bundle_and_full_auto_summary():
    ds, _ = get_sample_datasets(save_to_disk=False)
    cmap = build_common_column_map(ds)
    pii = detect_pii_across_datasets(ds)
    link = run_cross_dataset_linkage(ds, column_map=cmap, k_threshold=5)
    orig_risk = assess_privacy_risk(ds, pii, link, column_map=cmap, k_threshold=5)

    cfg = MitigationConfig(k_threshold=5, save_processed=False)
    mit_res = apply_mitigation(ds, pii_results=pii, config=cfg)
    mit_ds = mit_res["mitigated_datasets"]
    mit_cmap = build_common_column_map(mit_ds)
    mit_pii = detect_pii_across_datasets(mit_ds)
    mit_link = run_cross_dataset_linkage(mit_ds, column_map=mit_cmap, k_threshold=5)
    mit_risk = assess_privacy_risk(mit_ds, mit_pii, mit_link, column_map=mit_cmap, k_threshold=5)
    util = analyze_data_utility(ds, mit_ds)

    zip_bytes = build_anonymized_zip_bytes(mit_ds)
    with zipfile.ZipFile(BytesIO(zip_bytes), "r") as zf:
        names = set(zf.namelist())
        assert "hr_employees_anonymized.csv" in names
        assert "finance_employees_anonymized.csv" in names
        assert "security_access_anonymized.csv" in names

    fresh = summarize_full_auto_pipeline(
        list(ds.keys()), ds, {k: "Sample CSV" for k in ds}, pii, link, orig_risk, mit_risk, util, pdf_path="reports/test.pdf", reused=False
    )
    assert "Full Automated Pipeline Complete in One Go" in fresh
    assert str(orig_risk["overall_risk_score"]) in fresh
    assert str(mit_risk["overall_risk_score"]) in fresh
    assert str(util["overall_utility_retention_pct"]) in fresh
    assert "reports/test.pdf" in fresh

    cached = summarize_full_auto_pipeline(
        list(ds.keys()), ds, {k: "Sample CSV" for k in ds}, pii, link, orig_risk, mit_risk, util, pdf_path="reports/test.pdf", reused=True
    )
    assert "Already Uploaded, Analyzed & Exported (Cached)" in cached
    assert "no duplicate PDF" in cached


def test_run_full_auto_pipeline_strict_idempotency():
    import dashboard.ui_helpers as ui_helpers

    class _AttrDict(dict):
        def __getattr__(self, key):
            try:
                return self[key]
            except KeyError as exc:
                raise AttributeError(key) from exc

        def __setattr__(self, key, value):
            self[key] = value

    fake_state = _AttrDict()
    fake_st = MagicMock()
    fake_st.session_state = fake_state

    ds, expected = get_sample_datasets(save_to_disk=False)
    fake_pdf = MagicMock(return_value={"pdf_bytes": b"%PDF-fake", "saved_path": "reports/once.pdf"})
    fake_save = MagicMock(return_value=42)

    with (
        patch.object(ui_helpers, "st", fake_st),
        patch.object(ui_helpers, "generate_pdf_report", fake_pdf),
        patch.object(ui_helpers, "save_assessment", fake_save),
    ):
        cfg = MitigationConfig(k_threshold=5, save_processed=False)
        r1 = ui_helpers.run_full_auto_pipeline(
            datasets=ds,
            dataset_formats={k: "Sample CSV" for k in ds},
            assessment_name="Idempotency Test",
            sample_expected=expected,
            mit_cfg=cfg,
            save_history=True,
        )
        r2 = ui_helpers.run_full_auto_pipeline(
            datasets=ds,
            dataset_formats={k: "Sample CSV" for k in ds},
            assessment_name="Idempotency Test",
            sample_expected=expected,
            mit_cfg=cfg,
            save_history=True,
        )
        # Second call with identical data & config MUST reuse cache without regenerating PDF or DB row
        assert r1["reused"] is False
        assert r2["reused"] is True
        assert r1["fingerprint"] == r2["fingerprint"]
        assert r1["pdf_path"] == r2["pdf_path"] == "reports/once.pdf"
        assert fake_pdf.call_count == 1
        assert fake_save.call_count == 1

        # Calling run_mitigation_pipeline again with identical config MUST also skip regeneration
        assert ui_helpers.run_mitigation_pipeline(cfg, save_history=True) is False
        assert fake_save.call_count == 1

        # Changing a single cell invalidates fingerprint and triggers exactly one new run
        ds_mod = {k: v.copy() for k, v in ds.items()}
        ds_mod["HR_Employees"].loc[0, "age"] = 99
        r3 = ui_helpers.run_full_auto_pipeline(
            datasets=ds_mod,
            dataset_formats={k: "Sample CSV" for k in ds_mod},
            assessment_name="Idempotency Test",
            mit_cfg=cfg,
            save_history=True,
        )
        assert r3["reused"] is False
        assert r3["fingerprint"] != r1["fingerprint"]
        assert fake_pdf.call_count == 2
        assert fake_save.call_count == 2

