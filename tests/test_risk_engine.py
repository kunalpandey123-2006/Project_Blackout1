"""Unit tests for Privacy Risk Engine."""

from __future__ import annotations

from modules.data_generator import generate_synthetic_datasets
from modules.linkage_engine import run_cross_dataset_linkage
from modules.pii_detector import detect_pii_across_datasets
from modules.risk_engine import assess_privacy_risk


def test_risk_engine_computes_real_metrics_and_explanations():
    datasets = generate_synthetic_datasets(
        n_records=1000,
        seed=2027,
        overlap_ratio=0.75,
        unique_tail_ratio=0.25,
        include_residual_pii=True,
        save_to_disk=False,
    )
    pii = detect_pii_across_datasets(datasets)
    link = run_cross_dataset_linkage(datasets, k_threshold=5)
    risk = assess_privacy_risk(datasets, pii, link, k_threshold=5, l_threshold=2)

    assert risk["total_datasets"] == 3
    assert risk["total_records"] == 3000
    assert 0.0 < risk["overall_risk_score"] <= 100.0
    assert risk["overall_classification"] in {"Low", "Medium", "High", "Critical"}
    assert risk["overall_uniqueness_pct"] > 0.0
    assert risk["overall_min_k"] == 1
    assert risk["vulnerable_records"] > 0

    for ds_name, rec_df in risk["record_risk_tables"].items():
        assert "Risk_Score" in rec_df.columns
        assert "Risk_Explanation" in rec_df.columns
        assert (rec_df["Risk_Score"] >= 0.0).all() and (rec_df["Risk_Score"] <= 100.0).all()
