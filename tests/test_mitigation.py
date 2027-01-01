"""End-to-end tests for Mitigation, Utility Analysis, PDF Export, and SQLite History."""

from __future__ import annotations

from modules.data_generator import generate_synthetic_datasets
from modules.data_loader import build_common_column_map
from modules.history_manager import delete_assessment, get_assessment, list_assessments, save_assessment
from modules.linkage_engine import run_cross_dataset_linkage
from modules.mitigation_engine import MitigationConfig, apply_mitigation
from modules.pii_detector import detect_pii_across_datasets
from modules.report_generator import generate_pdf_report
from modules.risk_engine import assess_privacy_risk
from modules.utility_analyzer import analyze_data_utility


def test_mitigation_reduces_risk_preserves_utility_and_exports(tmp_path):
    datasets = generate_synthetic_datasets(
        n_records=1000,
        seed=2027,
        overlap_ratio=0.75,
        unique_tail_ratio=0.22,
        include_residual_pii=True,
        save_to_disk=False,
    )
    orig_snapshots = {k: v.copy() for k, v in datasets.items()}

    orig_pii = detect_pii_across_datasets(datasets)
    orig_link = run_cross_dataset_linkage(datasets, k_threshold=5)
    orig_risk = assess_privacy_risk(datasets, orig_pii, orig_link, k_threshold=5)

    cfg = MitigationConfig(
        age_bin_size=10,
        pin_mask_digits=3,
        group_categoricals=True,
        remove_direct_pii=True,
        pseudonymize_identifiers=True,
        suppress_rare_combos=True,
        rare_suppression_mode="targeted_mask",
        k_threshold=5,
        save_processed=True,
    )
    mit_res = apply_mitigation(datasets, orig_pii, config=cfg, output_dir=tmp_path / "processed")
    mit_datasets = mit_res["mitigated_datasets"]

    # Originals must remain strictly unmodified
    for k, df in orig_snapshots.items():
        assert datasets[k].equals(df)

    mit_cmap = build_common_column_map(mit_datasets)
    mit_pii = detect_pii_across_datasets(mit_datasets)
    mit_link = run_cross_dataset_linkage(mit_datasets, column_map=mit_cmap, k_threshold=5)
    mit_risk = assess_privacy_risk(mit_datasets, mit_pii, mit_link, column_map=mit_cmap, k_threshold=5)

    # Measurable drop in risk & direct PII
    assert mit_pii["direct_pii_columns"] == 0
    assert mit_risk["overall_risk_score"] < orig_risk["overall_risk_score"]
    assert mit_risk["overall_uniqueness_pct"] <= orig_risk["overall_uniqueness_pct"]
    assert mit_risk["overall_min_k"] >= 5

    # Utility analysis
    util = analyze_data_utility(datasets, mit_datasets)
    assert util["record_retention_pct"] == 100.0
    assert util["age_metrics"]["available"] is True
    assert util["transaction_amount_metrics"]["available"] is True
    assert util["overall_utility_retention_pct"] >= 75.0

    # PDF generation
    pdf_res = generate_pdf_report(
        assessment_name="Pytest End-to-End",
        datasets=datasets,
        pii_results=orig_pii,
        linkage_results=orig_link,
        orig_risk=orig_risk,
        mitigation_results=mit_res,
        mit_risk=mit_risk,
        utility_results=util,
        save_to_disk=True,
        output_dir=tmp_path / "reports",
    )
    assert pdf_res["pdf_bytes"].startswith(b"%PDF")
    assert len(pdf_res["pdf_bytes"]) > 2000

    # SQLite History persistence
    db_file = tmp_path / "test_history.db"
    row_id = save_assessment(
        assessment_name="Pytest Run",
        datasets=datasets,
        orig_risk=orig_risk,
        mit_risk=mit_risk,
        utility_results=util,
        mitigation_config={"k_threshold": 5},
        db_path=db_file,
    )
    hist_df = list_assessments(db_path=db_file)
    assert len(hist_df) == 1
    rec = get_assessment(row_id, db_path=db_file)
    assert rec is not None and rec["mitigated_risk_score"] == mit_risk["overall_risk_score"]
    delete_assessment(row_id, db_path=db_file)
    assert list_assessments(db_path=db_file).empty
