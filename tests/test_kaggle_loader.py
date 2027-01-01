"""Unit & integration tests for Kaggle benchmark folder layout and loader."""

from __future__ import annotations

import pandas as pd

from config import (
    ADULT_CENSUS_DIR,
    ANONYMIZED_DIR,
    IBM_TRANSACTIONS_DIR,
    PROCESSED_DIR,
    SPARKOV_TRANSACTIONS_DIR,
)
from modules.data_loader import build_common_column_map
from modules.kaggle_loader import inspect_kaggle_directories, load_kaggle_datasets
from modules.linkage_engine import run_cross_dataset_linkage
from modules.mitigation_engine import MitigationConfig, apply_mitigation
from modules.pii_detector import detect_pii_across_datasets
from modules.risk_engine import assess_privacy_risk


def test_required_directories_exist():
    for path in (
        ADULT_CENSUS_DIR,
        IBM_TRANSACTIONS_DIR,
        SPARKOV_TRANSACTIONS_DIR,
        PROCESSED_DIR,
        ANONYMIZED_DIR,
    ):
        assert path.exists() and path.is_dir(), f"Missing directory: {path}"


def test_kaggle_loader_normalizes_all_three_schemas_end_to_end(tmp_path):
    dirs = {
        "adult_census": tmp_path / "kaggle" / "adult_census",
        "ibm_transactions": tmp_path / "kaggle" / "ibm_transactions",
        "sparkov_transactions": tmp_path / "kaggle" / "sparkov_transactions",
    }
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    proc_dir = tmp_path / "processed"
    anon_dir = tmp_path / "anonymized"

    # Mock Adult Census CSV
    adult_df = pd.DataFrame(
        {
            "age": [25, 38, 38, 52, 25, 41],
            "sex": [" Male", " Female", " Female", " Male", " Male", " Female"],
            "education": [" Bachelors", " HS-grad", " HS-grad", " Masters", " Bachelors", " Some-college"],
            "occupation": [" Tech-support", " Sales", " Sales", " Exec-managerial", " Tech-support", " Craft-repair"],
            "native.country": [" United-States", " United-States", " United-States", " United-States", " United-States", " United-States"],
            "income": [" <=50K.", " >50K.", " >50K.", " >50K.", " <=50K.", " <=50K."],
        }
    )
    adult_df.to_csv(dirs["adult_census"] / "adult.csv", index=False)

    # Mock IBM Credit Card Transactions CSV
    ibm_df = pd.DataFrame(
        {
            "User": [0, 0, 1, 2, 2, 3],
            "Card": [0, 0, 1, 0, 0, 2],
            "Amount": ["$134.09", "$45.10", "$890.50", "$22.00", "$15.20", "$410.00"],
            "Merchant City": ["Austin", "Austin", "Denver", "Boston", "Boston", "Seattle"],
            "Merchant State": ["TX", "TX", "CO", "MA", "MA", "WA"],
            "Zip": ["73301", "73301", "80202", "02108", "02108", "98101"],
            "MCC": [5411, 5812, 4511, 5411, 5812, 5912],
            "Use Chip": ["Chip Transaction", "Swipe Transaction", "Online Transaction", "Chip Transaction", "Chip Transaction", "Online Transaction"],
            "Is Fraud?": ["No", "No", "Yes", "No", "No", "No"],
        }
    )
    ibm_df.to_csv(dirs["ibm_transactions"] / "ibm_cc.csv", index=False)

    # Mock Sparkov Transactions CSV
    sparkov_df = pd.DataFrame(
        {
            "trans_date_trans_time": ["2020-06-01 12:00:00"] * 6,
            "cc_num": [4532015112830301, 4532015112830301, 4916000012345678, 4556000098765432, 4556000098765432, 4024007189234567],
            "category": ["grocery_pos", "food_dining", "travel", "grocery_pos", "shopping_pos", "health_fitness"],
            "amt": [55.2, 42.0, 910.4, 28.9, 120.0, 75.5],
            "first": ["Alice", "Alice", "Bob", "Carol", "Carol", "David"],
            "last": ["Mercer", "Mercer", "Singh", "Rao", "Rao", "Patel"],
            "gender": ["F", "F", "M", "F", "F", "M"],
            "street": ["12 Oak Street", "12 Oak Street", "44 Pine Ave", "9 Lake Road", "9 Lake Road", "88 Park Lane"],
            "city": ["Austin", "Austin", "Denver", "Boston", "Boston", "Seattle"],
            "state": ["TX", "TX", "CO", "MA", "MA", "WA"],
            "zip": [73301, 73301, 80202, 2108, 2108, 98101],
            "job": ["Analyst", "Analyst", "Engineer", "Designer", "Designer", "Doctor"],
            "dob": ["1995-05-01", "1995-05-01", "1982-04-12", "1990-01-15", "1990-01-15", "1978-09-20"],
            "is_fraud": [0, 0, 1, 0, 0, 0],
        }
    )
    sparkov_df.to_csv(dirs["sparkov_transactions"] / "fraudTrain.csv", index=False)

    status = inspect_kaggle_directories(dirs)
    assert all(r["Status"] == "Ready" for r in status)

    loaded, _ = load_kaggle_datasets(sample_rows=100, save_processed=True, dataset_dirs=dirs, processed_dir=proc_dir)
    assert set(loaded.keys()) == {"Adult_Census", "IBM_Transactions", "Sparkov_Transactions"}
    assert (proc_dir / "adult_census_processed.csv").exists()
    assert (proc_dir / "ibm_transactions_processed.csv").exists()
    assert (proc_dir / "sparkov_transactions_processed.csv").exists()

    # Check schema normalization
    assert loaded["Adult_Census"]["Income band"].iloc[0] == "<=50K"
    assert abs(loaded["IBM_Transactions"]["Transaction amount"].iloc[0] - 134.09) < 1e-6
    assert loaded["Sparkov_Transactions"]["PIN code"].iloc[3] == "02108"
    assert loaded["Sparkov_Transactions"]["Gender"].iloc[0] == "Female"
    assert loaded["Sparkov_Transactions"]["Age"].iloc[0] == 25

    # End-to-end PII, linkage, risk, and anonymized output check
    cmap = build_common_column_map(loaded)
    pii = detect_pii_across_datasets(loaded)
    assert "Account identifiers" in set(pii["findings_df"]["Category"])
    assert "Names" in set(pii["findings_df"]["Category"])
    assert "PIN codes" in set(pii["findings_df"]["Category"])

    link = run_cross_dataset_linkage(loaded, column_map=cmap, k_threshold=3)
    assert link["overall_linkage_match_rate"] > 0.0

    orig_risk = assess_privacy_risk(loaded, pii, link, column_map=cmap, k_threshold=3)
    mit_res = apply_mitigation(
        loaded,
        pii,
        config=MitigationConfig(k_threshold=3, save_processed=True),
        output_dir=anon_dir,
    )
    assert (anon_dir / "adult_census_anonymized.csv").exists()
    assert (anon_dir / "ibm_transactions_anonymized.csv").exists()
    assert (anon_dir / "sparkov_transactions_anonymized.csv").exists()
    assert "Full_Name" not in mit_res["mitigated_datasets"]["Sparkov_Transactions"].columns
    assert orig_risk["overall_risk_score"] > 0.0


def test_ibm_aml_variant_normalization(tmp_path):
    ibm_dir = tmp_path / "ibm_transactions"
    ibm_dir.mkdir(parents=True)
    aml_df = pd.DataFrame(
        {
            "Timestamp": ["2022/09/01 00:20", "2022/09/01 00:25"],
            "From Bank": [10, 20],
            "Account": ["8000EBD30", "8000F4580"],
            "Amount Paid": [3697.34, 150.00],
            "Payment Currency": ["US Dollar", "US Dollar"],
            "Payment Format": ["Reinvestment", "ACH"],
            "Is Laundering": [0, 1],
        }
    )
    aml_df.to_csv(ibm_dir / "HI-Small_Trans.csv", index=False)
    loaded, _ = load_kaggle_datasets(
        sample_rows=50,
        save_processed=False,
        dataset_dirs={"ibm_transactions": ibm_dir},
        selected_keys=["ibm_transactions"],
    )
    df = loaded["IBM_Transactions"]
    assert "Account reference" in df.columns
    assert "Transaction amount" in df.columns
    assert "Transaction category" in df.columns
    assert df["Transaction category"].tolist() == ["Reinvestment", "ACH"]
