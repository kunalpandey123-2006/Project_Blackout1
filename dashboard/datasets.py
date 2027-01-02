"""Universal Dataset Import Centre: CSV, Excel, JSON, Parquet, SQLite, MySQL/PostgreSQL, Sample Data, Kaggle & Synthetic."""

from __future__ import annotations

import zipfile
from io import BytesIO
from pathlib import Path
from typing import Dict

import pandas as pd
import streamlit as st

from config import DEFAULT_RANDOM_SEED, DEFAULT_RECORD_COUNT, SYNTHETIC_DIR
from dashboard.ui_helpers import is_advanced_mode, render_kpi_card, render_page_banner, run_full_auto_pipeline
from modules.data_generator import generate_synthetic_datasets
from modules.data_loader import (
    COLUMN_ROLES,
    build_column_roles_map,
    build_common_column_map,
    detect_column_mismatches,
    get_shared_canonical_columns,
    infer_canonical_column,
    inspect_excel_sheets,
    inspect_sqlite_tables,
    load_excel_sheet,
    load_json_data,
    load_parquet_data,
    load_sqlite_table,
    load_uploaded_csv,
    profile_dataset,
    save_temp_sqlite,
)
from modules.db_connector import (
    SUPPORTED_DB_TYPES,
    list_db_tables,
    load_db_table_readonly,
    mask_connection_summary,
    verify_db_connection,
)
from modules.kaggle_loader import inspect_kaggle_directories, load_kaggle_datasets, save_kaggle_upload
from modules.sample_data import get_sample_datasets


def _commit_datasets(new_datasets: Dict[str, pd.DataFrame], new_formats: Dict[str, str], label: str | None = None, sample_expected=None) -> dict:
    return run_full_auto_pipeline(
        datasets=new_datasets,
        dataset_formats=new_formats,
        assessment_name=label or st.session_state.get("assessment_name", "Dataset Import Assessment"),
        sample_expected=sample_expected,
        save_history=True,
    )


def render() -> None:
    render_page_banner(
        "DATASET IMPORT CENTRE // UNIVERSAL INGESTION & MAPPING",
        "Import CSV, Excel, JSON, Parquet, SQLite, or read-only MySQL/PostgreSQL tables — processed 100% locally.",
    )

    tabs = st.tabs(
        [
            "Universal Import",
            "Database Connect (SQL)",
            "Sample Testing Mode",
            "Kaggle Benchmarks",
            "Synthetic Generator",
            "Smart Preview & Quality",
            "Intelligent Column Mapping",
        ]
    )
    tab_univ, tab_db, tab_sample, tab_kaggle, tab_gen, tab_profile, tab_map = tabs

    # --- TAB 0: Universal File Import ---
    with tab_univ:
        st.markdown("#### Drag & Drop Multi-Format File Import")
        st.caption(
            "Supported locally: **CSV** (`.csv`), **Excel** (`.xlsx`, `.xls`), **JSON** (`.json` with nested flattening), "
            "**Parquet** (`.parquet`), and **SQLite** (`.db`, `.sqlite`, `.sqlite3`, opened read-only). Original files are never modified."
        )
        mode = st.radio(
            "Import Mode",
            ["Append imported tables to workspace", "Replace active workspace"],
            horizontal=True,
            key="univ_import_mode",
        )
        save_disk = st.checkbox(
            "Save uploaded datasets to local disk (default: off — keep in memory only)",
            value=bool(st.session_state.get("save_datasets_to_disk", False)),
            key="datasets_save_to_disk",
            help="Privacy-by-default: uploaded sensitive datasets stay strictly in memory unless you explicitly enable disk saving.",
        )
        st.session_state.save_datasets_to_disk = save_disk
        ds_uploader_nonce = int(st.session_state.get("chat_uploader_nonce", 0))
        uploaded_files = st.file_uploader(
            "Upload one or more datasets (max 50 MB each)",
            type=["csv", "xlsx", "xls", "json", "parquet", "db", "sqlite", "sqlite3"],
            accept_multiple_files=True,
            key=f"universal_uploader_{ds_uploader_nonce}",
        )

        # Interactive worksheet / table selectors before final import
        excel_choices: Dict[str, tuple[bytes, list[str]]] = {}
        sqlite_choices: Dict[str, tuple[Path, list[str]]] = {}
        simple_files = []

        if uploaded_files:
            st.markdown("##### Detected Files & Sub-Table Selection")
            for up in uploaded_files:
                ext = Path(up.name).suffix.lower()
                raw = up.getvalue()
                if ext in {".xlsx", ".xls"}:
                    try:
                        sheets = inspect_excel_sheets(raw, up.name)
                        sel_sheets = st.multiselect(
                            f"Excel `{up.name}` — select worksheet(s) to import",
                            options=sheets,
                            default=[sheets[0]] if sheets else [],
                            key=f"xl_sheets_{up.name}_{len(raw)}",
                        )
                        if sel_sheets:
                            with st.expander(f"Preview worksheet — {up.name} / {sel_sheets[0]}", expanded=False):
                                engine = "xlrd" if ext == ".xls" else "openpyxl"
                                prev_df = pd.read_excel(BytesIO(raw), sheet_name=sel_sheets[0], nrows=10, engine=engine)
                                st.dataframe(prev_df, width="stretch", hide_index=True)
                        excel_choices[up.name] = (raw, sel_sheets)
                    except Exception as exc:
                        st.error(f"Could not inspect Excel workbook `{up.name}`: {exc}")
                elif ext in {".db", ".sqlite", ".sqlite3"}:
                    try:
                        cache_key = f"sqlite_tmp_{up.name}_{len(raw)}"
                        if cache_key not in st.session_state or not Path(st.session_state[cache_key]).exists():
                            st.session_state[cache_key] = str(save_temp_sqlite(raw, up.name))
                        tmp_path = Path(st.session_state[cache_key])
                        tables = inspect_sqlite_tables(tmp_path)
                        sel_tables = st.multiselect(
                            f"SQLite `{up.name}` — select table(s) (read-only)",
                            options=tables,
                            default=tables[:3] if tables else [],
                            key=f"sq_tbls_{up.name}_{len(raw)}",
                        )
                        sqlite_choices[up.name] = (tmp_path, sel_tables)
                    except Exception as exc:
                        st.error(f"Could not inspect SQLite database `{up.name}`: {exc}")
                else:
                    simple_files.append((up.name, ext, raw))
                    st.caption(f"Ready: `{up.name}` ({ext}, {round(len(raw) / 1024, 1)} KB)")

            if st.button("Import Selected Datasets & Run Baseline Scan", type="primary"):
                new_ds = {} if mode.startswith("Replace") else dict(st.session_state.get("datasets", {}))
                new_fmt = {} if mode.startswith("Replace") else dict(st.session_state.get("dataset_formats", {}))
                loaded_names = []
                errors = []

                with st.spinner("Validating, parsing, and profiling uploaded files locally..."):
                    for fname, ext, raw in simple_files:
                        try:
                            if ext == ".csv":
                                name, df, prof, _ = load_uploaded_csv(BytesIO(raw), fname, save_to_uploads=save_disk)
                            elif ext == ".json":
                                name, df, prof, _ = load_json_data(raw, fname, save_to_uploads=save_disk)
                            elif ext == ".parquet":
                                name, df, prof, _ = load_parquet_data(raw, fname, save_to_uploads=save_disk)
                            else:
                                raise ValueError(f"Unsupported format {ext}")
                            new_ds[name] = df
                            new_fmt[name] = prof["file_format"]
                            loaded_names.append(f"{name} ({prof['rows']:,} rows)")
                        except Exception as exc:
                            errors.append(f"**{fname}:** {exc}")

                    for fname, (raw, sel_sheets) in excel_choices.items():
                        for sh in sel_sheets:
                            try:
                                name, df, prof, _ = load_excel_sheet(raw, fname, sh, save_to_uploads=save_disk)
                                new_ds[name] = df
                                new_fmt[name] = prof["file_format"]
                                loaded_names.append(f"{name} ({prof['rows']:,} rows)")
                            except Exception as exc:
                                errors.append(f"**{fname}::{sh}:** {exc}")

                    for fname, (tmp_path, sel_tables) in sqlite_choices.items():
                        for tbl in sel_tables:
                            try:
                                name, df, prof, _ = load_sqlite_table(tmp_path, tbl, source_label=fname)
                                new_ds[name] = df
                                new_fmt[name] = prof["file_format"]
                                loaded_names.append(f"{name} ({prof['rows']:,} rows)")
                            except Exception as exc:
                                errors.append(f"**{fname}::{tbl}:** {exc}")

                for err in errors:
                    st.error(err)
                if loaded_names:
                    _commit_datasets(new_ds, new_fmt, label="Universal Imported Assessment")
                    st.success(f"Imported {len(loaded_names)} dataset(s): {', '.join(loaded_names)}")
                    st.rerun()

    # --- TAB 1: Optional Read-Only Database Connectivity ---
    with tab_db:
        st.markdown("#### Optional Read-Only External Database Connection (MySQL / PostgreSQL)")
        st.caption(
            "All connections enforce **read-only session/transaction modes** (`SELECT ... LIMIT` only). "
            "Passwords are never logged, stored in history, or displayed after connection."
        )
        c1, c2, c3, c4 = st.columns([1.2, 1.8, 0.8, 1.2])
        db_type = c1.selectbox("Database Engine", list(SUPPORTED_DB_TYPES.keys()), key="db_type")
        db_host = c2.text_input("Host", value="localhost", key="db_host")
        default_port = SUPPORTED_DB_TYPES[db_type]["default_port"]
        db_port = c3.number_input("Port", min_value=1, max_value=65535, value=int(default_port), key="db_port")
        db_user = c4.text_input("Username", value="", key="db_user")

        c5, c6 = st.columns([1.5, 1.5])
        db_pass = c5.text_input("Password (masked & never logged)", type="password", key="db_pass_input")
        db_name_in = c6.text_input("Database Name (optional for Test)", value="", key="db_name_input")

        if st.button("Test Read-Only Connection", type="secondary"):
            with st.spinner("Testing read-only database connectivity..."):
                ok, msg, avail_dbs = verify_db_connection(db_type, db_host, int(db_port), db_user, db_pass, db_name_in)
            if ok:
                st.success(msg)
                st.session_state.db_avail_list = avail_dbs
                st.session_state.db_masked_summary = mask_connection_summary(db_type, db_host, int(db_port), db_user, db_name_in)
            else:
                st.error(msg)

        if st.session_state.get("db_masked_summary"):
            st.info(f"Last tested endpoint: `{st.session_state.db_masked_summary}`")

        avail_dbs = st.session_state.get("db_avail_list", [])
        chosen_db = st.selectbox("Select Database", options=avail_dbs or ([db_name_in] if db_name_in else []))
        row_limit = st.number_input("Read-Only Row Cap per Table", min_value=100, max_value=50000, value=2000, step=500)

        if chosen_db and st.button("Inspect Tables & Columns"):
            try:
                with st.spinner("Inspecting tables (read-only)..."):
                    tables, col_meta = list_db_tables(db_type, db_host, int(db_port), db_user, db_pass, chosen_db)
                st.session_state.db_tables = tables
                st.session_state.db_col_meta = col_meta
                st.success(f"Found {len(tables)} table(s) in `{chosen_db}`.")
            except Exception as exc:
                st.error(f"Table inspection failed: {exc}")

        if st.session_state.get("db_tables"):
            sel_tables = st.multiselect("Select Table(s) to Import", st.session_state.db_tables)
            col_meta = st.session_state.get("db_col_meta", {})
            if sel_tables:
                with st.expander("Column Preview", expanded=True):
                    for tbl in sel_tables:
                        st.markdown(f"**Table: `{tbl}`**")
                        st.dataframe(pd.DataFrame(col_meta.get(tbl, [])), width="stretch", hide_index=True)

            if sel_tables and st.button("Import Selected Tables (Read-Only)", type="primary"):
                new_ds = dict(st.session_state.get("datasets", {}))
                new_fmt = dict(st.session_state.get("dataset_formats", {}))
                imported = []
                for tbl in sel_tables:
                    try:
                        df = load_db_table_readonly(db_type, db_host, int(db_port), db_user, db_pass, chosen_db, tbl, int(row_limit))
                        label = f"{chosen_db}_{tbl}"
                        new_ds[label] = df
                        new_fmt[label] = f"{db_type} (read-only)"
                        imported.append(label)
                    except Exception as exc:
                        st.error(f"Failed importing `{tbl}`: {exc}")
                if imported:
                    _commit_datasets(new_ds, new_fmt, label=f"{db_type} Read-Only Assessment")
                    st.success(f"Imported read-only table(s): {', '.join(imported)}. Original DB records untouched.")
                    st.rerun()

    # --- TAB 2: Small Dataset Testing Mode ---
    with tab_sample:
        st.markdown("#### Small Dataset Testing Mode (HR · Finance · Security Access)")
        st.caption(
            "Three compact 24-row **synthetic** datasets engineered with known missing values, unique `k=1` employees, "
            "and 1:1 cross-dataset links so any user can verify linkage and risk metrics manually."
        )
        sample_ds, expected = get_sample_datasets(save_to_disk=True)

        b1, b2, b3 = st.columns([1.4, 1.0, 1.2])
        if b1.button("Load All 3 Sample Datasets Together", type="primary", width="stretch"):
            _commit_datasets(
                sample_ds,
                {k: "Sample CSV (Testing)" for k in sample_ds},
                label="Sample Testing Assessment (HR / Finance / Security)",
                sample_expected=expected,
            )
            st.success("Loaded HR, Finance, and Security sample datasets (24 rows each) and ran baseline assessment!")
            st.rerun()

        if b2.button("Reset Sample Data", width="stretch"):
            fresh_ds, fresh_exp = get_sample_datasets(save_to_disk=True)
            _commit_datasets(
                fresh_ds,
                {k: "Sample CSV (Testing)" for k in fresh_ds},
                label="Sample Testing Assessment (Reset)",
                sample_expected=fresh_exp,
            )
            st.toast("Sample datasets reset cleanly to baseline.")
            st.rerun()

        zip_buf = BytesIO()
        with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, df in sample_ds.items():
                zf.writestr(f"{name.lower()}.csv", df.to_csv(index=False).encode("utf-8"))
        b3.download_button(
            "Download All Samples (.ZIP)",
            data=zip_buf.getvalue(),
            file_name="project_blackout_sample_datasets.zip",
            mime="application/zip",
            width="stretch",
        )

        dc1, dc2, dc3 = st.columns(3)
        for col, (name, df) in zip((dc1, dc2, dc3), sample_ds.items()):
            col.download_button(
                f"Download {name}.csv",
                data=df.to_csv(index=False).encode("utf-8"),
                file_name=f"{name.lower()}.csv",
                mime="text/csv",
                width="stretch",
                key=f"dl_sample_{name}",
            )

        st.markdown("##### Expected Verification Results (Ground Truth)")
        exp_df = pd.DataFrame(
            [
                {"Check": "Datasets / Rows per Silo / Total", "Expected": f"{expected['datasets']} / {expected['rows_per_dataset']} / {expected['total_rows']}"},
                {"Check": "Missing Values Total", "Expected": f"{expected['missing_values_total']} (2 HR emails + 1 Finance salary)"},
                {"Check": "Unique (k=1) Records per Dataset", "Expected": f"{expected['unique_k1_per_dataset']} ({expected['uniqueness_pct']}%)"},
                {"Check": "Shared Quasi-Identifiers", "Expected": ", ".join(expected["shared_quasi_identifiers"])},
                {"Check": "Unique 1:1 Matches per Dataset Pair", "Expected": str(expected["unique_1to1_links_per_pair"])},
                {"Check": "Post-Mitigation Target (k=5)", "Expected": f"Min k >= {expected['expected_post_mitigation_min_k']}, Uniqueness = {expected['expected_post_mitigation_uniqueness_pct']}%"},
            ]
        )
        st.dataframe(exp_df, width="stretch", hide_index=True)

        # Live comparison if sample datasets are currently active
        if st.session_state.get("sample_expected") and st.session_state.get("baseline_risk"):
            br = st.session_state.baseline_risk
            st.info(
                f"**Live Baseline Check:** Datasets=`{br['total_datasets']}`, Rows=`{br['total_records']}`, "
                f"Uniqueness=`{br['overall_uniqueness_pct']}%`, Min k=`{br['overall_min_k']}`, "
                f"Baseline Risk=`{br['overall_risk_score']} ({br['overall_classification']})`."
            )

    # --- TAB 3: Kaggle Benchmarks (Preserved) ---
    with tab_kaggle:
        st.markdown("#### Kaggle Benchmark Folders (`data/kaggle/`)")
        st.caption(
            "Place CSVs into `data/kaggle/adult_census/`, `data/kaggle/ibm_transactions/`, and `data/kaggle/sparkov_transactions/` "
            "(or upload below). Normalized tables save to `data/processed/`; anonymized outputs save to `data/anonymized/`."
        )
        status_rows = inspect_kaggle_directories()
        st.dataframe(pd.DataFrame(status_rows), width="stretch", hide_index=True)

        k_col1, k_col2 = st.columns([1.2, 1.5])
        with k_col1:
            sample_rows = st.number_input("Max Sample Rows per Kaggle CSV", min_value=500, max_value=50000, value=2000, step=500)
            ready_keys = [r["Key"] for r in status_rows if r["Status"] == "Ready"]
            selected_keys = st.multiselect("Select Available Kaggle Benchmarks", options=ready_keys, default=ready_keys)
            k_label = st.text_input("Assessment Label (Kaggle)", value="Kaggle Benchmark Assessment")
            if st.button("Load & Preprocess Kaggle Datasets", type="primary", disabled=(len(selected_keys) == 0)):
                with st.spinner("Loading, sampling, and normalizing Kaggle schemas..."):
                    loaded, msgs = load_kaggle_datasets(sample_rows=int(sample_rows), save_processed=True, selected_keys=selected_keys)
                for m in msgs:
                    st.info(m)
                if loaded:
                    _commit_datasets(loaded, {k: "Kaggle Benchmark CSV" for k in loaded}, label=k_label)
                    st.success(f"Loaded {len(loaded)} Kaggle dataset(s).")
                    st.rerun()
        with k_col2:
            st.markdown("**Upload Raw CSV Directly into `data/kaggle/`**")
            target_key = st.selectbox(
                "Target Benchmark Folder",
                options=["adult_census", "ibm_transactions", "sparkov_transactions"],
                format_func=lambda k: f"data/kaggle/{k}/",
            )
            k_file = st.file_uploader("Upload Kaggle CSV", type=["csv"], key="kaggle_csv_uploader")
            if k_file and st.button("Save CSV to Target Folder"):
                try:
                    out_path = save_kaggle_upload(target_key, k_file, k_file.name)
                    st.success(f"Saved `{out_path.name}` to `{out_path.parent}`.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Failed to save upload: {exc}")

    # --- TAB 4: Synthetic Generator (Preserved) ---
    with tab_gen:
        st.markdown("#### Generate Interconnected Synthetic Datasets (Zero Real Individuals)")
        c1, c2, c3, c4 = st.columns(4)
        n_records = c1.number_input("Records per Dataset", min_value=1000, max_value=20000, value=DEFAULT_RECORD_COUNT, step=200)
        seed = c2.number_input("Random Seed", min_value=1, max_value=999999, value=DEFAULT_RANDOM_SEED, step=1)
        overlap_ratio = c3.slider("Cross-Silo Cohort Overlap", min_value=0.30, max_value=1.00, value=0.72, step=0.05)
        unique_tail = c4.slider("Rare / Tail Profile Ratio", min_value=0.05, max_value=0.45, value=0.22, step=0.03)
        include_pii = st.checkbox("Include simulated residual direct PII leaks (Names, Emails, Phones, Addresses)", value=True)
        assessment_name = st.text_input("Assessment Label", value=st.session_state.get("assessment_name", "Synthetic Baseline Assessment"))

        if st.button("Generate 3 Synthetic Datasets & Run Assessment", type="primary"):
            with st.spinner("Generating synthetic datasets via Faker + NumPy..."):
                datasets = generate_synthetic_datasets(
                    n_records=int(n_records),
                    seed=int(seed),
                    overlap_ratio=float(overlap_ratio),
                    unique_tail_ratio=float(unique_tail),
                    include_residual_pii=bool(include_pii),
                    save_to_disk=True,
                    output_dir=SYNTHETIC_DIR,
                )
            _commit_datasets(datasets, {k: "Synthetic CSV" for k in datasets}, label=assessment_name)
            st.success(f"Generated {int(n_records):,} records across 3 interconnected datasets.")
            st.rerun()

    # --- TAB 5: Smart Preview & Data Quality Summary ---
    with tab_profile:
        datasets = st.session_state.get("datasets", {})
        fmt_map = st.session_state.get("dataset_formats", {})
        if not datasets:
            st.info("No datasets available yet. Import or load datasets from the tabs above.")
        else:
            profiles = [profile_dataset(name, df, file_format=fmt_map.get(name, "CSV (.csv)")) for name, df in datasets.items()]
            k1, k2, k3, k4 = st.columns(4)
            with k1:
                render_kpi_card("Active Datasets", str(len(profiles)), "Local in-memory silos", "#3B82F6")
            with k2:
                render_kpi_card("Total Rows", f"{sum(p['rows'] for p in profiles):,}", "Combined records", "#8B5CF6")
            with k3:
                render_kpi_card("Missing Cells", f"{sum(p['missing_values'] for p in profiles):,}", "Null / empty fields", "#F59E0B")
            with k4:
                render_kpi_card("Duplicate Rows", f"{sum(p['duplicate_rows'] for p in profiles):,}", "Exact duplicates", "#06B6D4")

            st.markdown("#### Data Quality Summary")
            health_df = pd.DataFrame(
                [
                    {
                        "Dataset": p["dataset"],
                        "Format_Source": p["file_format"],
                        "Rows": p["rows"],
                        "Columns": p["columns"],
                        "Completeness_Pct": p["completeness_pct"],
                        "Missing_Values": p["missing_values"],
                        "Duplicate_Rows": p["duplicate_rows"],
                        "Alerts": "; ".join(p["quality_alerts"]) if p["quality_alerts"] else "Clean",
                    }
                    for p in profiles
                ]
            )
            st.dataframe(health_df, width="stretch", hide_index=True)

            sel_ds = st.selectbox("Inspect Dataset Schema & Sample Records", list(datasets.keys()))
            sel_prof = next(p for p in profiles if p["dataset"] == sel_ds)
            col_left, col_right = st.columns([1.15, 1.15])
            with col_left:
                st.markdown("**Column Names, Data Types & Privacy Role**")
                st.dataframe(sel_prof["column_profile"], width="stretch", hide_index=True)
            with col_right:
                st.markdown(f"**Sample Records — `{sel_ds}` ({sel_prof['file_format']})**")
                st.dataframe(datasets[sel_ds].head(25), width="stretch", hide_index=True)

    # --- TAB 6: Intelligent Column Mapping & Composite Keys ---
    with tab_map:
        datasets = st.session_state.get("datasets", {})
        if not datasets:
            st.info("Load datasets first to configure intelligent column mapping.")
        else:
            st.markdown("#### Value-Aware Column Classification & Common Key Mapping")
            st.caption(
                "Columns are automatically classified into **Direct Identifier**, **Quasi-Identifier**, "
                "**Sensitive Attribute**, or **Non-Sensitive Attribute** using both names and actual cell values. "
                "Override any classification below before running linkage."
            )
            cmap = st.session_state.get("column_map") or build_common_column_map(datasets)
            roles_map = st.session_state.get("column_roles") or build_column_roles_map(datasets)

            # Semantic mismatch warnings
            mismatches = detect_column_mismatches(datasets, cmap)
            if mismatches:
                st.warning("Detected similarly named/mapped columns with **different value patterns**:")
                st.dataframe(pd.DataFrame(mismatches), width="stretch", hide_index=True)

            canonical_choices = sorted(
                {
                    "age", "gender", "pin_code", "city", "state", "income_band",
                    "transaction_category", "transaction_amount", "account_reference",
                    "check_in_category", "usage_patterns", "full_name", "email",
                    "phone_number", "address", "occupation", "department",
                }.union({infer_canonical_column(c) for df in datasets.values() for c in df.columns})
            )

            updated_map = {}
            updated_roles = {}
            for ds_name, df in datasets.items():
                with st.expander(f"Column Mapping & Privacy Roles — {ds_name}", expanded=is_advanced_mode()):
                    ds_map = {}
                    ds_roles = {}
                    for col in df.columns:
                        mc1, mc2, mc3 = st.columns([1.4, 1.3, 1.3])
                        mc1.markdown(f"`{col}`")
                        default_c = cmap.get(ds_name, {}).get(col, infer_canonical_column(col))
                        c_opts = canonical_choices if default_c in canonical_choices else [default_c] + canonical_choices
                        chosen_c = mc2.selectbox(
                            "Canonical Name",
                            options=c_opts,
                            index=c_opts.index(default_c),
                            key=f"map_{ds_name}_{col}",
                            label_visibility="collapsed",
                        )
                        default_r = roles_map.get(ds_name, {}).get(col, "Non-Sensitive Attribute")
                        chosen_r = mc3.selectbox(
                            "Privacy Role",
                            options=COLUMN_ROLES,
                            index=COLUMN_ROLES.index(default_r) if default_r in COLUMN_ROLES else 3,
                            key=f"role_{ds_name}_{col}",
                            label_visibility="collapsed",
                        )
                        ds_map[col] = chosen_c
                        ds_roles[col] = chosen_r
                    updated_map[ds_name] = ds_map
                    updated_roles[ds_name] = ds_roles

            shared = get_shared_canonical_columns(datasets, updated_map, exclude_direct_ids=True)
            st.markdown("#### Configure Composite Key for Cross-Dataset Linkage")
            comp_keys = st.multiselect(
                "Select shared columns to include in the composite linkage key (leave empty to auto-prioritize QIs)",
                options=sorted(shared.keys()),
                default=[k for k in st.session_state.get("custom_linkage_keys", []) if k in shared],
                help="A composite key combines multiple quasi-identifiers (e.g., age + gender + pin_code + city) to check cross-dataset matching exposure.",
            )

            if st.button("Apply Intelligent Mapping & Re-Run Full Pipeline", type="primary"):
                res = run_full_auto_pipeline(
                    datasets=datasets,
                    dataset_formats=st.session_state.get("dataset_formats"),
                    assessment_name=st.session_state.get("assessment_name", "Mapped Assessment"),
                    sample_expected=st.session_state.get("sample_expected"),
                    column_map=updated_map,
                    column_roles=updated_roles,
                    custom_linkage_keys=comp_keys,
                    save_history=True,
                )
                if res["reused"]:
                    st.info("Mapping unchanged — showing cached full pipeline results (nothing regenerated).")
                else:
                    st.success("Column classifications, mappings, and composite keys updated; full pipeline recalculated and cached.")
                st.rerun()

            if shared:
                st.markdown("##### Common Columns Across Datasets")
                st.dataframe(
                    pd.DataFrame([{"Canonical_Column": k, "Datasets": ", ".join(v), "Count": len(v)} for k, v in shared.items()]),
                    width="stretch",
                    hide_index=True,
                )
