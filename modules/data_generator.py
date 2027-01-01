"""Synthetic interconnected dataset generator for Project Blackout.

Generates strictly synthetic (non-real) multi-silo datasets with controlled
quasi-identifier overlap and optional residual PII leaks to demonstrate
cross-dataset re-identification risks and DPDP redaction workflows.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
from faker import Faker

from config import (
    DEFAULT_RANDOM_SEED,
    DEFAULT_RECORD_COUNT,
    SYNTHETIC_DIR,
)

# Synthetic city -> realistic PIN code pools (standard common prefixes + rare tail PINs)
CITY_PIN_POOLS: Dict[str, Dict[str, List[str]]] = {
    "Pune": {
        "common": ["411001", "411014", "411018", "411038", "411045", "411057"],
        "rare": ["411091", "411092", "411094", "411097"],
    },
    "Bengaluru": {
        "common": ["560001", "560034", "560037", "560066", "560078", "560103"],
        "rare": ["560111", "560114", "560117", "560119"],
    },
    "Mumbai": {
        "common": ["400001", "400050", "400053", "400072", "400076", "400093"],
        "rare": ["400105", "400107", "400109", "400112"],
    },
    "Hyderabad": {
        "common": ["500001", "500016", "500032", "500034", "500081", "500084"],
        "rare": ["500095", "500096", "500098", "500099"],
    },
    "Delhi": {
        "common": ["110001", "110016", "110019", "110025", "110048", "110075"],
        "rare": ["110097", "110098", "110099", "110094"],
    },
    "Chennai": {
        "common": ["600001", "600017", "600020", "600042", "600096", "600113"],
        "rare": ["600127", "600128", "600129", "600130"],
    },
    "Jaipur": {
        "common": ["302001", "302004", "302015", "302017", "302020"],
        "rare": ["302035", "302037", "302039"],
    },
    "Kochi": {
        "common": ["682001", "682016", "682018", "682020", "682030"],
        "rare": ["682041", "682042", "682044"],
    },
}

GENDERS = ["Male", "Female", "Non-Binary"]
INCOME_BANDS = ["< 3L", "3L - 6L", "6L - 10L", "10L - 18L", "18L - 30L", "30L - 50L", "50L+"]
TXN_CATEGORIES = [
    "Fine Dining",
    "Artisan Coffee",
    "Organic Grocery",
    "Quick Service",
    "Luxury Boutique",
    "Electronics Hub",
    "Home Essentials",
    "Specialty Pharmacy",
    "Diagnostic Lab",
    "Wellness Clinic",
    "Flight Booking",
    "Metro Transit",
    "EV Charging",
    "Cloud SaaS",
    "Streaming Media",
]
CHECKIN_CATEGORIES = [
    "Specialty Cafe",
    "Rooftop Bistro",
    "Night Lounge",
    "Tech Park Campus",
    "Co-working Hub",
    "Airport Terminal",
    "Metro Station",
    "Cardiology Clinic",
    "Fitness Studio",
    "Dental Center",
    "Boutique Mall",
    "Supermarket",
]
USAGE_PATTERNS = [
    "Early Commuter (06:00-08:30)",
    "Office Hours (09:00-17:30)",
    "Evening Rush (18:00-20:30)",
    "Late Night Active (22:00-02:00)",
    "Weekend Bruncher",
    "Weekend Shopper",
    "Remote Continuous",
    "Sporadic Traveller",
]

STREET_WORDS = ["MG Road", "Link Ave", "Tech Park Rd", "Ring Road", "Lakeview Ln", "Station Rd", "Greenway St", "Parkside Ave"]


def generate_synthetic_datasets(
    n_records: int = DEFAULT_RECORD_COUNT,
    seed: int = DEFAULT_RANDOM_SEED,
    overlap_ratio: float = 0.72,
    unique_tail_ratio: float = 0.22,
    include_residual_pii: bool = True,
    save_to_disk: bool = True,
    output_dir: Path | None = None,
) -> Dict[str, pd.DataFrame]:
    """Generate three interconnected synthetic datasets (>= 1,000 rows default).

    - Dataset A: Demographics (Age, Gender, PIN code, City, plus synthetic context)
    - Dataset B: Financial (Income band, Transaction category, Transaction amount, Account reference, plus shared QIs)
    - Dataset C: Location and Behaviour (PIN code, City, Check-in category, Usage patterns, plus shared QIs)

    All data is 100% synthetic via Faker + NumPy RNG; no real individuals exist.
    """
    if n_records < 100:
        raise ValueError("n_records must be at least 100.")
    if not (0.1 <= overlap_ratio <= 1.0):
        raise ValueError("overlap_ratio must be between 0.1 and 1.0.")

    rng = np.random.default_rng(seed)
    fake = Faker("en_IN")
    Faker.seed(seed)

    cities = list(CITY_PIN_POOLS.keys())
    cohort_size = max(n_records, int(n_records * 1.15))

    # Build base synthetic population attributes
    cohort_rows = []
    for idx in range(cohort_size):
        is_rare_profile = rng.random() < unique_tail_ratio
        city = str(rng.choice(cities))
        if is_rare_profile:
            pin_code = str(rng.choice(CITY_PIN_POOLS[city]["rare"]))
            age = int(rng.choice([19, 21, 58, 61, 64, 67, 71, 74]))
            gender = str(rng.choice(GENDERS, p=[0.42, 0.42, 0.16]))
            income_band = str(rng.choice(INCOME_BANDS, p=[0.08, 0.10, 0.14, 0.18, 0.20, 0.17, 0.13]))
            txn_cat = str(rng.choice(TXN_CATEGORIES))
            checkin_cat = str(rng.choice(CHECKIN_CATEGORIES))
            usage_pat = str(rng.choice(USAGE_PATTERNS))
            txn_amt = float(np.round(rng.uniform(12500.0, 98500.0), 2))
        else:
            pin_code = str(rng.choice(CITY_PIN_POOLS[city]["common"]))
            # Cluster common ages slightly so k-anonymity forms realistic cohorts after mitigation
            age = int(np.clip(rng.normal(33, 9), 20, 62))
            gender = str(rng.choice(GENDERS, p=[0.49, 0.49, 0.02]))
            income_band = str(rng.choice(INCOME_BANDS[:5], p=[0.12, 0.28, 0.30, 0.20, 0.10]))
            txn_cat = str(rng.choice(TXN_CATEGORIES[:10]))
            checkin_cat = str(rng.choice(CHECKIN_CATEGORIES[:8]))
            usage_pat = str(rng.choice(USAGE_PATTERNS[:6]))
            txn_amt = float(np.round(rng.lognormal(mean=7.4, sigma=0.75), 2))

        first = fake.first_name()
        last = fake.last_name()
        synth_name = f"{first} {last}"
        slug = f"{first.lower()}.{last.lower()}.{idx}"
        synth_email = f"{slug}@synth-blackout.example"
        synth_phone = f"+91-9{int(rng.integers(100000000, 999999999))}"
        synth_addr = f"Plot {int(rng.integers(10, 490))}, {rng.choice(STREET_WORDS)}, {city} {pin_code}"
        acct_ref = f"ACCT-{seed % 100:02d}{idx + 1000:05d}"

        cohort_rows.append(
            {
                "_cohort_idx": idx,
                "Age": age,
                "Gender": gender,
                "PIN code": pin_code,
                "City": city,
                "Income band": income_band,
                "Transaction category": txn_cat,
                "Transaction amount": txn_amt,
                "Account reference": acct_ref,
                "Check-in category": checkin_cat,
                "Usage patterns": usage_pat,
                "Synthetic name": synth_name,
                "Contact email": synth_email,
                "Phone number": synth_phone,
                "Street address": synth_addr,
            }
        )

    cohort_df = pd.DataFrame(cohort_rows)

    # Select overlapping core + dataset-specific disjoint slices so overlap is realistic
    core_count = int(n_records * overlap_ratio)
    core_indices = rng.choice(cohort_size, size=core_count, replace=False)

    remaining_pool = np.setdiff1d(np.arange(cohort_size), core_indices)
    extra_needed = n_records - core_count

    def pick_indices() -> np.ndarray:
        if len(remaining_pool) >= extra_needed:
            extra = rng.choice(remaining_pool, size=extra_needed, replace=False)
        else:
            extra = rng.choice(cohort_size, size=extra_needed, replace=True)
        combined = np.concatenate([core_indices, extra])
        rng.shuffle(combined)
        return combined

    idx_a = pick_indices()
    idx_b = pick_indices()
    idx_c = pick_indices()

    # Dataset A: Demographics
    sub_a = cohort_df.iloc[idx_a].reset_index(drop=True)
    df_a = pd.DataFrame(
        {
            "Record_ID": [f"DEM-{i + 1:05d}" for i in range(n_records)],
            "Age": sub_a["Age"],
            "Gender": sub_a["Gender"],
            "PIN code": sub_a["PIN code"],
            "City": sub_a["City"],
        }
    )
    if include_residual_pii:
        # Simulate partial residual PII leaks (direct identifiers) for PII hunter & redaction
        leak_mask = rng.random(n_records) < 0.35
        df_a["Full_Name"] = np.where(leak_mask, sub_a["Synthetic name"], "REDACTED_NAME")
        df_a["Phone_Number"] = np.where(rng.random(n_records) < 0.28, sub_a["Phone number"], None)
        df_a["Residential_Address"] = np.where(rng.random(n_records) < 0.30, sub_a["Street address"], None)

    # Dataset B: Financial (shares Age, PIN code, City quasi-identifiers for cross-silo linkage)
    sub_b = cohort_df.iloc[idx_b].reset_index(drop=True)
    df_b = pd.DataFrame(
        {
            "Txn_ID": [f"FIN-{i + 1:05d}" for i in range(n_records)],
            "Account reference": sub_b["Account reference"],
            "Age": sub_b["Age"],
            "PIN code": sub_b["PIN code"],
            "City": sub_b["City"],
            "Income band": sub_b["Income band"],
            "Transaction category": sub_b["Transaction category"],
            "Transaction amount": sub_b["Transaction amount"],
        }
    )
    if include_residual_pii:
        df_b["Billing_Email"] = np.where(rng.random(n_records) < 0.32, sub_b["Contact email"], None)

    # Dataset C: Location and Behaviour (shares PIN code, City, Age, Gender quasi-identifiers)
    sub_c = cohort_df.iloc[idx_c].reset_index(drop=True)
    df_c = pd.DataFrame(
        {
            "Session_ID": [f"LOC-{i + 1:05d}" for i in range(n_records)],
            "Age": sub_c["Age"],
            "Gender": sub_c["Gender"],
            "PIN code": sub_c["PIN code"],
            "City": sub_c["City"],
            "Check-in category": sub_c["Check-in category"],
            "Usage patterns": sub_c["Usage patterns"],
        }
    )
    if include_residual_pii:
        df_c["Contact_Snippet"] = np.where(
            rng.random(n_records) < 0.25,
            sub_c["Synthetic name"] + " | " + sub_c["Phone number"],
            "Device Session Log",
        )

    datasets = {
        "Demographics": df_a,
        "Financial": df_b,
        "Location_Behaviour": df_c,
    }

    if save_to_disk:
        target_dir = output_dir or SYNTHETIC_DIR
        target_dir.mkdir(parents=True, exist_ok=True)
        filenames = {
            "Demographics": "demographics.csv",
            "Financial": "financial.csv",
            "Location_Behaviour": "location_behaviour.csv",
        }
        for key, df in datasets.items():
            df.to_csv(target_dir / filenames[key], index=False)

    return datasets


def load_saved_synthetic_datasets(source_dir: Path | None = None) -> Dict[str, pd.DataFrame]:
    """Load synthetic datasets from disk if present, otherwise return empty dict."""
    target_dir = source_dir or SYNTHETIC_DIR
    mapping = {
        "Demographics": target_dir / "demographics.csv",
        "Financial": target_dir / "financial.csv",
        "Location_Behaviour": target_dir / "location_behaviour.csv",
    }
    loaded: Dict[str, pd.DataFrame] = {}
    for name, path in mapping.items():
        if path.exists():
            loaded[name] = pd.read_csv(path, dtype={"PIN code": str})
    return loaded
