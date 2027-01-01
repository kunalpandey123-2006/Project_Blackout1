"""Unit tests for synthetic data generator and CSV loader."""

from __future__ import annotations

from io import BytesIO

import pandas as pd

from modules.data_generator import generate_synthetic_datasets, load_saved_synthetic_datasets
from modules.data_loader import (
    build_common_column_map,
    get_shared_canonical_columns,
    load_uploaded_csv,
    profile_dataset,
)


def test_generate_synthetic_datasets_schema_and_overlap(tmp_path):
    datasets = generate_synthetic_datasets(
        n_records=1000,
        seed=42,
        overlap_ratio=0.75,
        include_residual_pii=True,
        save_to_disk=True,
        output_dir=tmp_path,
    )
    assert set(datasets.keys()) == {"Demographics", "Financial", "Location_Behaviour"}
    for name, df in datasets.items():
        assert len(df) == 1000, f"{name} should have 1000 rows"

    assert {"Age", "Gender", "PIN code", "City"}.issubset(datasets["Demographics"].columns)
    assert {"Income band", "Transaction category", "Transaction amount", "Account reference"}.issubset(
        datasets["Financial"].columns
    )
    assert {"PIN code", "City", "Check-in category", "Usage patterns"}.issubset(
        datasets["Location_Behaviour"].columns
    )

    reloaded = load_saved_synthetic_datasets(tmp_path)
    assert set(reloaded.keys()) == {"Demographics", "Financial", "Location_Behaviour"}
    assert len(reloaded["Demographics"]) == 1000

    cmap = build_common_column_map(datasets)
    shared = get_shared_canonical_columns(datasets, cmap)
    assert "pin_code" in shared
    assert "city" in shared
    assert "age" in shared


def test_upload_validation_and_profiling(tmp_path):
    df = pd.DataFrame(
        {
            "User_Age": [25, 30, 30, None],
            "PinCode": ["411001", "560001", "560001", "400001"],
            "City": ["Pune", "Bengaluru", "Bengaluru", "Mumbai"],
        }
    )
    csv_bytes = df.to_csv(index=False).encode("utf-8")
    name, loaded_df, prof, _ = load_uploaded_csv(BytesIO(csv_bytes), "custom_silo.csv", save_to_uploads=True, upload_dir=tmp_path)
    assert name == "custom_silo"
    assert prof["rows"] == 4
    assert prof["missing_values"] == 1
    assert prof["duplicate_rows"] == 1
    assert "pin_code" in set(prof["column_profile"]["Canonical_Mapping"])

    prof_again = profile_dataset(name, loaded_df)
    assert prof_again["columns"] == 3
