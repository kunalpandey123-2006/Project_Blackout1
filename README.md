# PROJECT BLACKOUT

**Cross-Dataset Re-identification Risk Detection and Mitigation Platform**  
Hackathon: **INCURSION 2027** · Track: **Firewall Zero** · Problem Statement: **FZ-3**

## Overview
Project Blackout detects and mitigates cross-dataset re-identification risks across independently anonymized synthetic silos (**Demographics**, **Financial**, **Location & Behaviour**) or user-uploaded CSV datasets.

## Project Structure
```text
project_blackout/
├── data/
│   ├── kaggle/
│   │   ├── adult_census/
│   │   ├── ibm_transactions/
│   │   └── sparkov_transactions/
│   ├── processed/
│   └── anonymized/
├── modules/
├── dashboard/
├── tests/
├── app.py
└── requirements.txt
```

## Core Capabilities
1. **Kaggle Benchmark Loader (`modules/kaggle_loader.py`)**: Inspects, samples, and normalizes schemas for `adult_census/`, `ibm_transactions/` (credit card & AML variants), and `sparkov_transactions/`, writing cleaned tables to `data/processed/`.
2. **Synthetic Data Generator (`modules/data_generator.py`)**: Generates interconnected synthetic datasets (>= 1,000 rows per silo) via Faker + NumPy with controlled quasi-identifier overlap and simulated residual PII leaks.
3. **Dataset Upload & Alignment (`modules/data_loader.py`)**: Multi-CSV validation, missing/duplicate diagnostics, type classification, and canonical quasi-identifier column mapping.
4. **Hybrid PII Detection (`modules/pii_detector.py`)**: Regex + spaCy NER detection of Names, Emails, Phone numbers, PIN/ZIP codes, Addresses, and Account identifiers, separating Direct Identifiers from Quasi-Identifiers.
5. **Cross-Dataset Linkage (`modules/linkage_engine.py`)**: Composite key matching, exact & rare/unique (`1:1`) combination identification, and cross-silo exposure metrics.
6. **Privacy Risk Engine (`modules/risk_engine.py`)**: Real, configurable calculation of Uniqueness %, $k$-anonymity, $l$-diversity, linkage match rate, and 0–100 record/dataset risk scores with human-readable explanations.
7. **Privacy Mitigation (`modules/mitigation_engine.py`)**: Age grouping, PIN masking, categorical taxonomy grouping, direct PII removal, salted synthetic identifier tokenization, and rare combination suppression saved to `data/anonymized/` while keeping originals untouched.
8. **Before-vs-After & Data Utility (`modules/utility_analyzer.py`)**: Measures risk reduction % alongside retention of mean age, mean transaction amount, income distribution, and category distributions.
9. **Executive PDF & CSV Exports (`modules/report_generator.py`)**: Generates structured ReportLab PDF audit reports and anonymized CSV/ZIP bundles.
10. **Assessment History (`modules/history_manager.py`)**: Persists assessment snapshots and historical risk trajectories in SQLite (`data/blackout_history.db`).

## Quick Start

```powershell
cd d:\master_dsa\project_blackout
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m streamlit run app.py
```
