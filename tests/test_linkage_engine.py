"""Unit tests for cross-dataset linkage engine."""

from __future__ import annotations

import pandas as pd

from modules.data_generator import generate_synthetic_datasets
from modules.linkage_engine import run_cross_dataset_linkage


def test_linkage_engine_finds_unique_and_composite_matches():
    ds_a = pd.DataFrame(
        {
            "Age": [29, 45, 45, 61],
            "PIN code": ["411091", "411001", "411001", "560111"],
            "City": ["Pune", "Pune", "Pune", "Bengaluru"],
        }
    )
    ds_b = pd.DataFrame(
        {
            "Age": [29, 45, 45, 33],
            "PIN code": ["411091", "411001", "411001", "400001"],
            "City": ["Pune", "Pune", "Pune", "Mumbai"],
            "Transaction amount": [5000.0, 1200.0, 1400.0, 900.0],
        }
    )

    res = run_cross_dataset_linkage({"A": ds_a, "B": ds_b}, k_threshold=3, rare_threshold=2)
    assert "age" in res["shared_columns"]
    assert "pin_code" in res["shared_columns"]
    assert not res["pairwise_df"].empty
    assert int(res["pairwise_df"]["Unique_1to1_Matches"].max()) >= 1
    assert res["overall_unique_match_rate"] > 0.0
    assert not res["exposed_combos_df"].empty


def test_linkage_on_synthetic_datasets_is_nonzero():
    datasets = generate_synthetic_datasets(n_records=1000, seed=2027, overlap_ratio=0.72, save_to_disk=False)
    res = run_cross_dataset_linkage(datasets, k_threshold=5)
    assert res["overall_linkage_match_rate"] > 0.0
    assert res["global_chain_stats"].get("common_tuples", 0) > 0
