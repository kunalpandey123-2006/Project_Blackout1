# Kaggle Benchmark Datasets Directory

Place downloaded Kaggle benchmark CSV files into the matching subfolders below, or upload them directly from the **Dataset Management → Kaggle Benchmark Datasets** tab in the Streamlit app.

| Subfolder | Typical CSV Filename(s) | Key Normalized Columns |
| --- | --- | --- |
| `adult_census/` | `adult.csv` | `Age`, `Gender`, `Income band`, `Education`, `Occupation`, `Marital status`, `Native country` |
| `ibm_transactions/` | `credit_card_transactions-ibm_v2.csv`, `User0_credit_card_transactions.csv`, `HI-Small_Trans.csv` | `Account reference`, `Transaction amount`, `Transaction category`, `City`, `PIN code` |
| `sparkov_transactions/` | `fraudTrain.csv`, `fraudTest.csv` | `Account reference`, `Full_Name`, `Residential_Address`, `Age` (from `dob`), `Gender`, `PIN code`, `City`, `Transaction category`, `Transaction amount` |

- Cleaned and sampled datasets are saved to `data/processed/`.
- Privacy-mitigated (anonymized) outputs are saved to `data/anonymized/`.
- Only use public/organizer-approved benchmark or synthetic datasets; never ingest real confidential personal data.
