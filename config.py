"""Central configuration for Project Blackout (INCURSION 2027 · Firewall Zero · FZ-3)."""

from pathlib import Path

PROJECT_NAME = "PROJECT BLACKOUT"
PROJECT_TITLE = "Cross-Dataset Re-identification Risk Detection and Mitigation Platform"
HACKATHON = "INCURSION 2027"
TRACK = "Firewall Zero"
PS_CODE = "FZ-3"

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
SYNTHETIC_DIR = DATA_DIR / "synthetic"
UPLOADS_DIR = DATA_DIR / "uploads"
KAGGLE_DIR = DATA_DIR / "kaggle"
ADULT_CENSUS_DIR = KAGGLE_DIR / "adult_census"
IBM_TRANSACTIONS_DIR = KAGGLE_DIR / "ibm_transactions"
SPARKOV_TRANSACTIONS_DIR = KAGGLE_DIR / "sparkov_transactions"
PROCESSED_DIR = DATA_DIR / "processed"
ANONYMIZED_DIR = DATA_DIR / "anonymized"
SAMPLES_DIR = DATA_DIR / "samples"
REPORTS_DIR = BASE_DIR / "reports"
DB_PATH = DATA_DIR / "blackout_history.db"

KAGGLE_DATASET_DIRS = {
    "adult_census": ADULT_CENSUS_DIR,
    "ibm_transactions": IBM_TRANSACTIONS_DIR,
    "sparkov_transactions": SPARKOV_TRANSACTIONS_DIR,
}

for _d in (
    DATA_DIR,
    SYNTHETIC_DIR,
    UPLOADS_DIR,
    KAGGLE_DIR,
    ADULT_CENSUS_DIR,
    IBM_TRANSACTIONS_DIR,
    SPARKOV_TRANSACTIONS_DIR,
    PROCESSED_DIR,
    ANONYMIZED_DIR,
    SAMPLES_DIR,
    REPORTS_DIR,
):
    _d.mkdir(parents=True, exist_ok=True)

# Default dataset generation settings
DEFAULT_RECORD_COUNT = 1200
DEFAULT_RANDOM_SEED = 2027

# Risk Engine defaults (weights sum to 1.0)
DEFAULT_K_THRESHOLD = 5
DEFAULT_L_THRESHOLD = 2
DEFAULT_RARE_THRESHOLD = 3

DEFAULT_RISK_WEIGHTS = {
    "uniqueness_k": 0.35,
    "cross_linkage": 0.35,
    "direct_pii": 0.20,
    "l_diversity": 0.10,
}

RISK_THRESHOLDS = [
    (0.0, 25.0, "Low", "#10B981"),
    (25.0, 50.0, "Medium", "#F59E0B"),
    (50.0, 75.0, "High", "#F97316"),
    (75.0, 100.01, "Critical", "#EF4444"),
]

# Canonical column synonym mapping for automatic cross-dataset alignment
COLUMN_SYNONYMS = {
    "age": ["age", "user_age", "customer_age", "age_years", "age_group"],
    "gender": ["gender", "sex", "user_gender"],
    "pin_code": ["pin_code", "pincode", "pin code", "pin", "postal_code", "zip", "zipcode", "zip_code"],
    "city": ["city", "town", "location_city", "metro_city", "municipality", "merchant_city", "merchant city"],
    "income_band": ["income_band", "income band", "income", "salary_band", "income_group", "bonus_band"],
    "transaction_category": [
        "transaction_category", "transaction category", "txn_category",
        "merchant_category", "spend_category", "category", "mcc",
        "payment_format", "payment format", "expense_category",
    ],
    "transaction_amount": [
        "transaction_amount", "transaction amount", "txn_amount",
        "amount", "spend_amount", "amt", "amount_paid", "amount paid",
        "amount_received", "amount received", "salary", "annual_salary",
    ],
    "account_reference": [
        "account_reference", "account reference", "acct_ref", "account_id",
        "acct_id", "account_no", "account", "cc_num", "from_account", "badge_id", "emp_id", "employee_id",
    ],
    "check_in_category": ["check_in_category", "check-in category", "checkin_category", "venue_category", "poi_category", "access_zone"],
    "usage_patterns": ["usage_patterns", "usage patterns", "usage_pattern", "activity_pattern", "behavior_pattern", "use_chip", "use chip", "entry_pattern"],
    "full_name": ["full_name", "name", "customer_name", "holder_name", "user_name", "synthetic_name", "employee_name"],
    "email": ["email", "email_address", "contact_email", "billing_email", "mail"],
    "phone_number": ["phone_number", "phone", "mobile", "contact_phone", "phone_no"],
    "address": ["address", "street_address", "home_address", "mailing_address", "address_hint", "street", "residential_address"],
    "occupation": ["occupation", "job", "job_title", "role", "designation"],
    "department": ["department", "dept", "team"],
}

DEFAULT_QUASI_IDENTIFIERS = [
    "age",
    "gender",
    "pin_code",
    "city",
    "income_band",
    "transaction_category",
    "check_in_category",
    "usage_patterns",
]

DEFAULT_SENSITIVE_COLUMNS = [
    "income_band",
    "transaction_category",
    "transaction_amount",
    "check_in_category",
    "usage_patterns",
]

# Generalization taxonomies for categorical grouping
TRANSACTION_CATEGORY_TAXONOMY = {
    "Fine Dining": "Food & Hospitality",
    "Artisan Coffee": "Food & Hospitality",
    "Organic Grocery": "Food & Hospitality",
    "Quick Service": "Food & Hospitality",
    "Luxury Boutique": "Retail & Lifestyle",
    "Electronics Hub": "Retail & Lifestyle",
    "Home Essentials": "Retail & Lifestyle",
    "Specialty Pharmacy": "Healthcare & Wellness",
    "Diagnostic Lab": "Healthcare & Wellness",
    "Wellness Clinic": "Healthcare & Wellness",
    "Flight Booking": "Travel & Mobility",
    "Metro Transit": "Travel & Mobility",
    "EV Charging": "Travel & Mobility",
    "Cloud SaaS": "Digital Services",
    "Streaming Media": "Digital Services",
}

CHECKIN_CATEGORY_TAXONOMY = {
    "Specialty Cafe": "Dining & Social",
    "Rooftop Bistro": "Dining & Social",
    "Night Lounge": "Dining & Social",
    "Tech Park Campus": "Work & Transit",
    "Co-working Hub": "Work & Transit",
    "Airport Terminal": "Work & Transit",
    "Metro Station": "Work & Transit",
    "Cardiology Clinic": "Medical & Fitness",
    "Fitness Studio": "Medical & Fitness",
    "Dental Center": "Medical & Fitness",
    "Boutique Mall": "Shopping & Errands",
    "Supermarket": "Shopping & Errands",
}

USAGE_PATTERN_TAXONOMY = {
    "Early Commuter (06:00-08:30)": "Weekday Commute",
    "Office Hours (09:00-17:30)": "Weekday Commute",
    "Evening Rush (18:00-20:30)": "Off-Peak / Evening",
    "Late Night Active (22:00-02:00)": "Off-Peak / Evening",
    "Weekend Bruncher": "Weekend Leisure",
    "Weekend Shopper": "Weekend Leisure",
    "Remote Continuous": "Hybrid / Remote",
    "Sporadic Traveller": "Hybrid / Remote",
}

INCOME_BAND_TAXONOMY = {
    "< 3L": "Entry (< 6L)",
    "3L - 6L": "Entry (< 6L)",
    "6L - 10L": "Mid-Tier (6L - 18L)",
    "10L - 18L": "Mid-Tier (6L - 18L)",
    "18L - 30L": "Upper Tier (18L+)",
    "30L - 50L": "Upper Tier (18L+)",
    "50L+": "Upper Tier (18L+)",
}

# Dark cybersecurity UI palette
THEME_COLORS = {
    "bg_primary": "#070913",
    "bg_secondary": "#0E1324",
    "card_bg": "#13182E",
    "card_border": "#262D4D",
    "purple": "#8B5CF6",
    "purple_dark": "#6D28D9",
    "blue": "#3B82F6",
    "cyan": "#06B6D4",
    "text_primary": "#F8FAFC",
    "text_muted": "#94A3B8",
    "low": "#10B981",
    "medium": "#F59E0B",
    "high": "#F97316",
    "critical": "#EF4444",
}
