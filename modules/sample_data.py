"""Small Dataset Testing Mode: deterministic HR, Finance, and Security Access samples.

Contains 24 synthetic rows per dataset (strictly non-real, @blackout-sample.example)
engineered with exact verifiable missing values, duplicate rows, k=1 uniques, and
1:1 cross-dataset linkage paths so non-technical users can manually verify results.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Tuple

import pandas as pd

from config import SAMPLES_DIR


def _build_sample_dataframes() -> Dict[str, pd.DataFrame]:
    # 20 unique shared employees + 4 repeated cohort profiles = 24 rows per silo
    # Rows 0..5 are intentionally rare/unique k=1 records across all 3 datasets!
    # Rows 6..21 form groups of 4 sharing (age, gender, pin_code, city).
    # Rows 22..23 introduce 1 exact duplicate check-in / edge profile and realistic nulls.
    profiles = [
        # 6 unique (k=1) vulnerable individuals (never real people)
        ("Aarav Kulkarni", "aarav.k@blackout-sample.example", "+91-9810000101", 29, "Male", "411091", "Pune", "R&D", "Security Architect", "ACCT-5001", 2850000, "Upper", "Cloud Infra", "BADGE-901", "Vault Wing", "Late Night", "L5"),
        ("Meera Nair", "meera.n@blackout-sample.example", "+91-9810000102", 58, "Female", "682041", "Kochi", "Executive", "VP Compliance", "ACCT-5002", 4200000, "Upper", "Travel", "BADGE-902", "Board Room", "Early Morning", "L5"),
        ("Rohan Deshmukh", "rohan.d@blackout-sample.example", "+91-9810000103", 23, "Non-Binary", "560114", "Bengaluru", "AI Labs", "ML Researcher", "ACCT-5003", 1650000, "Mid", "Hardware", "BADGE-903", "GPU Bunker", "Late Night", "L4"),
        ("Priya Iyer", "priya.i@blackout-sample.example", "+91-9810000104", 62, "Female", "600129", "Chennai", "Legal", "General Counsel", "ACCT-5004", 3900000, "Upper", "Advisory", "BADGE-904", "Legal Archive", "Office Hours", "L5"),
        ("Kabir Sharma", "kabir.s@blackout-sample.example", "+91-9810000105", 47, "Male", "302035", "Jaipur", "Finance", "Treasury Lead", "ACCT-5005", 2400000, "Upper", "Audit", "BADGE-905", "Treasury Cage", "Office Hours", "L4"),
        ("Zoya Khan", "zoya.k@blackout-sample.example", "+91-9810000106", 31, "Female", "400109", "Mumbai", "Risk", "Fraud Analyst", "ACCT-5006", 1950000, "Mid", "Forensics", "BADGE-906", "SOC Floor", "Night Shift", "L4"),
    ]

    # 3 groups of 6 records sharing identical (age, gender, pin_code, city) -> k = 6 safe cohorts
    cohorts = [
        ("Pune", "411014", 32, "Male", "Engineering", "Software Engineer", 1200000, "Mid", "Office Supplies", "Main Floor", "Office Hours", "L2"),
        ("Bengaluru", "560034", 28, "Female", "Product", "Product Analyst", 1350000, "Mid", "Team Meals", "Tech Hub", "Office Hours", "L2"),
        ("Hyderabad", "500081", 36, "Male", "Operations", "Ops Specialist", 980000, "Entry", "Commute", "Ops Wing", "Shift Day", "L1"),
    ]
    seq = 107
    acct_seq = 5007
    badge_seq = 907
    first_names = ["Dev", "Neha", "Siddharth", "Ananya", "Vikram", "Tara"]
    for c_idx, (city, pin, age, gender, dept, occ, sal, bband, exp_cat, zone, pat, clr) in enumerate(cohorts):
        for j in range(6):
            fn = first_names[j]
            ln = f"Synth{c_idx + 1}{j + 1}"
            full_name = f"{fn} {ln}"
            email = f"{fn.lower()}.{ln.lower()}@blackout-sample.example"
            phone = f"+91-9810000{seq}"
            profiles.append(
                (
                    full_name, email, phone, age, gender, pin, city, dept, occ,
                    f"ACCT-{acct_seq}", sal + j * 15000, bband, exp_cat,
                    f"BADGE-{badge_seq}", zone, pat, clr,
                )
            )
            seq += 1
            acct_seq += 1
            badge_seq += 1

    hr_rows = []
    fin_rows = []
    sec_rows = []
    for i, p in enumerate(profiles):
        (
            name, email, phone, age, gender, pin, city, dept, occ,
            acct, sal, bband, exp_cat, badge, zone, pat, clr,
        ) = p
        hr_rows.append(
            {
                "employee_name": name,
                "email": email if i not in (10, 17) else None,  # 2 intentional missing values
                "phone": phone,
                "age": age,
                "gender": gender,
                "pin_code": pin,
                "city": city,
                "department": dept,
                "occupation": occ,
            }
        )
        fin_rows.append(
            {
                "account_id": acct,
                "age": age,
                "gender": gender,
                "pin_code": pin,
                "city": city,
                "salary": sal if i != 12 else None,  # 1 intentional missing value
                "bonus_band": bband,
                "expense_category": exp_cat,
            }
        )
        sec_rows.append(
            {
                "badge_id": badge,
                "age": age,
                "gender": gender,
                "pin_code": pin,
                "city": city,
                "access_zone": zone,
                "entry_pattern": pat,
                "clearance_level": clr,
            }
        )

    return {
        "HR_Employees": pd.DataFrame(hr_rows),
        "Finance_Employees": pd.DataFrame(fin_rows),
        "Security_Access": pd.DataFrame(sec_rows),
    }


def get_sample_datasets(save_to_disk: bool = True, output_dir: Path | None = None) -> Tuple[Dict[str, pd.DataFrame], Dict[str, Any]]:
    """Return the 3 small synthetic testing datasets and their exact expected ground-truth metrics."""
    datasets = _build_sample_dataframes()
    if save_to_disk:
        target = output_dir or SAMPLES_DIR
        target.mkdir(parents=True, exist_ok=True)
        files = {
            "HR_Employees": "sample_hr_employees.csv",
            "Finance_Employees": "sample_finance_employees.csv",
            "Security_Access": "sample_security_access.csv",
        }
        for key, df in datasets.items():
            df.to_csv(target / files[key], index=False)

    expected = {
        "datasets": 3,
        "rows_per_dataset": 24,
        "total_rows": 72,
        "missing_values_total": 3,       # 2 emails in HR + 1 salary in Finance
        "unique_k1_per_dataset": 6,      # Rows 0..5 are k=1 unique
        "uniqueness_pct": 25.0,          # 6 / 24 = 25.0%
        "min_k_baseline": 1,
        "unique_1to1_links_per_pair": 6, # Each dataset pair links those exact 6 unique profiles 1:1
        "shared_quasi_identifiers": ["age", "city", "gender", "pin_code"],
        "direct_pii_present": [
            "HR_Employees: employee_name, email, phone",
            "Finance_Employees: account_id",
            "Security_Access: badge_id",
        ],
        "expected_post_mitigation_min_k": 5,
        "expected_post_mitigation_uniqueness_pct": 0.0,
        "verification_notes": [
            "6 of 24 rows (25.0%) in each dataset are unique (k=1) on (age, gender, pin_code, city).",
            "18 of 24 rows (75.0%) belong to 3 safe cohorts of size 6 (k=6 >= 5).",
            "All 3 dataset pairs yield exactly 6 unique 1:1 cross-dataset linkage matches before mitigation.",
            "After mitigation (k=5, remove direct PII, pseudonymize IDs, generalize age/PIN, mask rare combos), uniqueness drops from 25.0% to 0.0% and min k rises from 1 to >= 5.",
        ],
    }
    return datasets, expected
