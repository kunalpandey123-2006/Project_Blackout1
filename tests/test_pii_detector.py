"""Unit tests for Regex + spaCy PII detection."""

from __future__ import annotations

import pandas as pd

from modules.data_generator import generate_synthetic_datasets
from modules.pii_detector import detect_pii_across_datasets


def test_pii_detector_identifies_all_required_categories():
    datasets = generate_synthetic_datasets(n_records=1000, seed=101, include_residual_pii=True, save_to_disk=False)
    res = detect_pii_across_datasets(datasets)
    findings = res["findings_df"]
    categories = set(findings["Category"].tolist())

    assert "Emails" in categories
    assert "Phone numbers" in categories
    assert "PIN codes" in categories
    assert "Addresses" in categories
    assert "Account identifiers" in categories
    assert "Names" in categories

    assert res["direct_pii_columns"] >= 4
    assert res["quasi_id_columns"] >= 4
    assert set(findings["Identifier_Type"].unique()) == {"Direct Identifier", "Quasi-Identifier"}


def test_pii_detector_ignores_pseudonymized_tokens():
    df = pd.DataFrame(
        {
            "Account reference": ["ANON-11223344", "ANON-AABBCCDD"],
            "PIN code": ["411***", "560***"],
            "City": ["Pune", "Bengaluru"],
        }
    )
    res = detect_pii_across_datasets({"Clean": df})
    assert res["direct_pii_columns"] == 0
    assert res["direct_pii_occurrences"] == 0
