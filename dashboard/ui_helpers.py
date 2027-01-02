"""Shared UI styling, Plotly helpers, and session pipeline orchestration."""

from __future__ import annotations

from typing import Any, Dict, Optional

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from config import (
    DEFAULT_K_THRESHOLD,
    DEFAULT_L_THRESHOLD,
    DEFAULT_QUASI_IDENTIFIERS,
    DEFAULT_RECORD_COUNT,
    DEFAULT_RISK_WEIGHTS,
    SYNTHETIC_DIR,
    THEME_COLORS,
)
from modules.auth_manager import save_user_analysis
from modules.copilot_engine import build_anonymized_zip_bytes, compute_dataset_fingerprint
from modules.data_generator import generate_synthetic_datasets, load_saved_synthetic_datasets
from modules.data_loader import build_column_roles_map, build_common_column_map
from modules.history_manager import init_db, save_assessment
from modules.linkage_engine import run_cross_dataset_linkage
from modules.mitigation_engine import MitigationConfig, apply_mitigation
from modules.pii_detector import detect_pii_across_datasets
from modules.report_generator import generate_pdf_report
from modules.risk_engine import assess_privacy_risk
from modules.utility_analyzer import analyze_data_utility

PLOTLY_COLORWAY = ["#8B5CF6", "#3B82F6", "#06B6D4", "#10B981", "#F59E0B", "#EF4444"]


def inject_cyber_css(theme_mode: str = "Cyber Cyan") -> None:
    mode_s = str(theme_mode)
    is_emerald = mode_s.startswith("Emerald")
    is_cyan = mode_s.startswith("Cyber Cyan")
    if is_emerald:
        bg_base = "#050A09"
        glow_a = "rgba(16, 185, 129, 0.14)"
        glow_b = "rgba(6, 182, 212, 0.10)"
        grid_line = "rgba(16, 185, 129, 0.06)"
        accent = "#10B981"
        accent_border = "rgba(16, 185, 129, 0.45)"
        accent_glow = "rgba(16, 185, 129, 0.25)"
        title_grad = "linear-gradient(90deg, #F8FAFC, #6EE7B7, #22D3EE)"
        hero_end = "rgba(6, 78, 59, 0.55)"
        card_top = "#0D1715"
        card_bot = "#070D0C"
        card_border = "#1D332E"
        sidebar_top = "#07100E"
        delta_color = "#6EE7B7"
        btn_text = "#050908"
    elif is_cyan:
        bg_base = "#04070F"
        glow_a = "rgba(6, 182, 212, 0.14)"
        glow_b = "rgba(30, 64, 175, 0.15)"
        grid_line = "rgba(6, 182, 212, 0.045)"
        accent = "#06B6D4"
        accent_border = "rgba(34, 211, 238, 0.42)"
        accent_glow = "rgba(6, 182, 212, 0.26)"
        title_grad = "linear-gradient(90deg, #F8FAFC, #67E8F9, #38BDF8)"
        hero_end = "rgba(12, 42, 72, 0.62)"
        card_top = "#0B1328"
        card_bot = "#060B17"
        card_border = "#1B2E4E"
        sidebar_top = "#050A16"
        delta_color = "#67E8F9"
        btn_text = "#031016"
    else:
        bg_base = "#070913"
        glow_a = "rgba(109, 40, 217, 0.14)"
        glow_b = "rgba(37, 99, 235, 0.12)"
        grid_line = "rgba(139, 92, 246, 0.05)"
        accent = "#8B5CF6"
        accent_border = "rgba(139, 92, 246, 0.45)"
        accent_glow = "rgba(109, 40, 217, 0.28)"
        title_grad = "linear-gradient(90deg, #F8FAFC, #C4B5FD, #60A5FA)"
        hero_end = "rgba(46, 16, 101, 0.62)"
        card_top = "#131932"
        card_bot = "#0D1121"
        card_border = "#283157"
        sidebar_top = "#0B0F1E"
        delta_color = "#A78BFA"
        btn_text = "#F8FAFC"

    st.markdown(
        f"""
        <style>
        .stApp {{
            background-color: {bg_base};
            background-image:
                radial-gradient(circle at 12% 10%, {glow_a}, transparent 36%),
                radial-gradient(circle at 88% 12%, {glow_b}, transparent 34%),
                linear-gradient({grid_line} 1px, transparent 1px),
                linear-gradient(90deg, {grid_line} 1px, transparent 1px);
            background-size: 100% 100%, 100% 100%, 38px 38px, 38px 38px;
            color: #F8FAFC;
        }}
        [data-testid="stSidebar"] {{
            background: linear-gradient(180deg, {sidebar_top} 0%, {bg_base} 100%);
            border-right: 1px solid {card_border};
        }}
        /* Crisp pill-shaped primary buttons */
        button[kind="primary"] {{
            background: {accent} !important;
            border: 1px solid {accent_border} !important;
            border-radius: 999px !important;
            color: {btn_text} !important;
            font-weight: 700 !important;
            box-shadow: 0 4px 16px {accent_glow} !important;
            transition: transform 0.15s ease, box-shadow 0.15s ease !important;
        }}
        button[kind="primary"]:hover {{
            transform: translateY(-1px);
            box-shadow: 0 6px 22px {accent_glow} !important;
        }}
        /* Style collapsed sidebar expand button as a crisp three-line (☰) hamburger icon */
        [data-testid="stSidebarCollapsedControl"] button,
        [data-testid="collapsedControl"] button,
        button[data-testid="stExpandSidebarButton"] {{
            background: rgba(15, 23, 32, 0.94) !important;
            border: 1px solid {accent_border} !important;
            border-radius: 10px !important;
            width: 42px !important;
            height: 42px !important;
            display: flex !important;
            align-items: center !important;
            justify-content: center !important;
            box-shadow: 0 4px 14px {accent_glow} !important;
            position: relative !important;
        }}
        [data-testid="stSidebarCollapsedControl"] button svg,
        [data-testid="collapsedControl"] button svg,
        button[data-testid="stExpandSidebarButton"] svg,
        [data-testid="stSidebarCollapsedControl"] button span,
        [data-testid="collapsedControl"] button span,
        button[data-testid="stExpandSidebarButton"] span {{
            opacity: 0 !important;
            width: 0 !important;
            height: 0 !important;
            overflow: hidden !important;
        }}
        [data-testid="stSidebarCollapsedControl"] button::before,
        [data-testid="collapsedControl"] button::before,
        button[data-testid="stExpandSidebarButton"]::before {{
            content: "☰" !important;
            font-size: 20px !important;
            line-height: 1 !important;
            color: #F8FAFC !important;
            font-weight: 700 !important;
            opacity: 1 !important;
        }}
        [data-testid="stSidebarCollapsedControl"] button:hover,
        [data-testid="collapsedControl"] button:hover,
        button[data-testid="stExpandSidebarButton"]:hover {{
            border-color: {accent} !important;
            background: {glow_a} !important;
        }}
        .pb-chat-hero {{
            background: linear-gradient(135deg, {card_top}, {hero_end});
            border: 1px solid {accent_border};
            border-radius: 16px;
            padding: 18px 24px;
            margin-bottom: 14px;
            box-shadow: 0 12px 32px rgba(0, 0, 0, 0.40);
        }}
        [data-testid="stChatMessage"] {{
            background: rgba(15, 20, 36, 0.80);
            border: 1px solid {card_border};
            border-radius: 14px;
            padding: 14px 16px;
            margin-bottom: 10px;
            backdrop-filter: blur(8px);
        }}
        [data-testid="stChatInput"] textarea {{
            background-color: {card_bot} !important;
            color: #F8FAFC !important;
        }}
        .pb-header-banner {{
            background: linear-gradient(135deg, {card_top}, {hero_end});
            border: 1px solid {accent_border};
            border-radius: 14px;
            padding: 18px 22px;
            margin-bottom: 18px;
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
        }}
        .pb-title {{
            font-size: 1.55rem;
            font-weight: 800;
            letter-spacing: 0.04em;
            background: {title_grad};
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin: 0;
        }}
        .pb-subtitle {{
            color: #94A3B8;
            font-size: 0.90rem;
            margin-top: 4px;
            margin-bottom: 0;
        }}
        .pb-card {{
            background: linear-gradient(160deg, {card_top} 0%, {card_bot} 100%);
            border: 1px solid {card_border};
            border-radius: 12px;
            padding: 16px 18px;
            margin-bottom: 12px;
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.25);
        }}
        .pb-kpi-card {{
            background: linear-gradient(165deg, {card_top} 0%, {card_bot} 100%);
            border: 1px solid {card_border};
            border-top: 3px solid {accent};
            border-radius: 12px;
            padding: 14px 16px;
            min-height: 136px;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            transition: transform 0.16s ease, border-color 0.16s ease;
        }}
        .pb-kpi-card:hover {{
            transform: translateY(-2px);
            border-color: {accent_border};
        }}
        .pb-kpi-label {{
            color: #94A3B8;
            font-size: 0.78rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            margin-bottom: 6px;
        }}
        .pb-kpi-value {{
            color: #F8FAFC;
            font-size: 1.48rem;
            font-weight: 800;
            line-height: 1.15;
        }}
        .pb-kpi-delta {{
            color: {delta_color};
            font-size: 0.80rem;
            margin-top: 5px;
        }}
        .pb-badge {{
            display: inline-block;
            padding: 3px 10px;
            border-radius: 999px;
            font-size: 0.76rem;
            font-weight: 700;
            letter-spacing: 0.04em;
        }}
        .pb-badge-low {{ background: rgba(16,185,129,0.18); color: #34D399; border: 1px solid rgba(16,185,129,0.45); }}
        .pb-badge-medium {{ background: rgba(245,158,11,0.18); color: #FBBF24; border: 1px solid rgba(245,158,11,0.45); }}
        .pb-badge-high {{ background: rgba(249,115,22,0.18); color: #FB923C; border: 1px solid rgba(249,115,22,0.45); }}
        .pb-badge-critical {{ background: rgba(239,68,68,0.18); color: #F87171; border: 1px solid rgba(239,68,68,0.45); }}
        div[data-testid="stMetric"] {{
            background: {card_top};
            border: 1px solid {card_border};
            padding: 12px 14px;
            border-radius: 10px;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def risk_badge_html(label: str) -> str:
    cls = label.lower() if label.lower() in {"low", "medium", "high", "critical"} else "medium"
    return f'<span class="pb-badge pb-badge-{cls}">{label.upper()}</span>'


def render_kpi_card(label: str, value: str, subtext: str = "", border_color: str = "#8B5CF6") -> None:
    st.markdown(
        f"""
        <div class="pb-kpi-card" style="border-top-color: {border_color};">
            <div class="pb-kpi-label">{label}</div>
            <div class="pb-kpi-value">{value}</div>
            <div class="pb-kpi-delta">{subtext}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_page_banner(title: str, subtitle: str) -> None:
    st.markdown(
        f"""
        <div class="pb-header-banner">
            <div class="pb-title">{title}</div>
            <div class="pb-subtitle">{subtitle}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def style_plotly_fig(fig: go.Figure, title: Optional[str] = None, height: int = 360) -> go.Figure:
    fig.update_layout(
        title=dict(text=title, font=dict(size=15, color="#F8FAFC")) if title else None,
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(14,19,36,0.55)",
        font=dict(color="#E2E8F0", size=12),
        colorway=PLOTLY_COLORWAY,
        margin=dict(l=20, r=20, t=46 if title else 20, b=20),
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(color="#CBD5E1")),
    )
    fig.update_xaxes(gridcolor="rgba(148,163,184,0.12)", zerolinecolor="rgba(148,163,184,0.18)")
    fig.update_yaxes(gridcolor="rgba(148,163,184,0.12)", zerolinecolor="rgba(148,163,184,0.18)")
    return fig


def ensure_session_state() -> None:
    """Initialize SQLite DB, synthetic baseline datasets, and assessment cache."""
    init_db()
    if "initialized" in st.session_state:
        return

    st.session_state.k_threshold = DEFAULT_K_THRESHOLD
    st.session_state.l_threshold = DEFAULT_L_THRESHOLD
    st.session_state.risk_weights = dict(DEFAULT_RISK_WEIGHTS)
    st.session_state.selected_qis = list(DEFAULT_QUASI_IDENTIFIERS)
    st.session_state.assessment_name = "Synthetic Baseline Assessment"

    saved = load_saved_synthetic_datasets(SYNTHETIC_DIR)
    if len(saved) >= 3:
        datasets = saved
    else:
        datasets = generate_synthetic_datasets(n_records=DEFAULT_RECORD_COUNT, save_to_disk=True)

    st.session_state.datasets = datasets
    st.session_state.dataset_formats = {k: "Synthetic CSV" for k in datasets}
    st.session_state.column_map = build_common_column_map(datasets)
    st.session_state.column_roles = build_column_roles_map(datasets)
    st.session_state.custom_linkage_keys = []
    st.session_state.sample_expected = None
    st.session_state.ui_mode = "Simple Mode (Guided)"
    st.session_state.mitigation_results = None
    st.session_state.mitigated_pii = None
    st.session_state.mitigated_linkage = None
    st.session_state.mitigated_risk = None
    st.session_state.utility_results = None
    st.session_state.pdf_report = None
    st.session_state.anonymized_zip_bytes = None
    st.session_state.pipeline_cache = {}
    st.session_state.last_pipeline_fingerprint = None
    st.session_state.last_mitigation_fingerprint = None
    st.session_state.last_report_sig = None

    run_baseline_pipeline(save_history=False)
    st.session_state.initialized = True


def _mit_cfg_to_dict(cfg: MitigationConfig) -> Dict[str, Any]:
    return {
        "age_bin_size": int(cfg.age_bin_size),
        "pin_mask_digits": int(cfg.pin_mask_digits),
        "group_categoricals": bool(cfg.group_categoricals),
        "group_income": bool(cfg.group_income),
        "remove_direct_pii": bool(cfg.remove_direct_pii),
        "pseudonymize_identifiers": bool(cfg.pseudonymize_identifiers),
        "suppress_columns": sorted(str(c) for c in (cfg.suppress_columns or [])),
        "suppress_rare_combos": bool(cfg.suppress_rare_combos),
        "rare_suppression_mode": str(cfg.rare_suppression_mode),
        "k_threshold": int(cfg.k_threshold),
    }


def get_active_theme_accent() -> str:
    return "emerald" if str(st.session_state.get("ui_theme", "")).startswith("Emerald") else "purple"


def get_active_fingerprint(
    datasets: Optional[Dict[str, pd.DataFrame]] = None,
    mit_cfg: Optional[MitigationConfig] = None,
    column_map: Optional[Dict[str, Dict[str, str]]] = None,
    column_roles: Optional[Dict[str, Dict[str, str]]] = None,
    custom_linkage_keys: Optional[list[str]] = None,
) -> str:
    active_ds = datasets if datasets is not None else st.session_state.get("datasets", {})
    if not active_ds:
        return ""
    cmap = column_map if column_map is not None else st.session_state.get("column_map") or build_common_column_map(active_ds)
    roles = column_roles if column_roles is not None else st.session_state.get("column_roles") or build_column_roles_map(active_ds)
    k_val = int(mit_cfg.k_threshold) if mit_cfg is not None else int(st.session_state.get("k_threshold", DEFAULT_K_THRESHOLD))
    save_disk = bool(st.session_state.get("save_datasets_to_disk", False))
    cfg = mit_cfg if mit_cfg is not None else MitigationConfig(k_threshold=k_val, save_processed=save_disk)
    ckeys = custom_linkage_keys if custom_linkage_keys is not None else (st.session_state.get("custom_linkage_keys") or [])
    return compute_dataset_fingerprint(
        active_ds,
        k_threshold=k_val,
        l_threshold=int(st.session_state.get("l_threshold", DEFAULT_L_THRESHOLD)),
        risk_weights=st.session_state.get("risk_weights", DEFAULT_RISK_WEIGHTS),
        custom_keys=list(ckeys),
        column_map=cmap,
        column_roles=roles,
        mit_cfg_dict=_mit_cfg_to_dict(cfg),
    )


def get_workflow_progress() -> Dict[str, bool]:
    """Dynamically compute completion status for the 9-step Guided Privacy Assessment."""
    has_data = bool(st.session_state.get("datasets"))
    has_map = bool(st.session_state.get("column_map")) and has_data
    has_pii = bool(st.session_state.get("baseline_pii"))
    has_link = bool(st.session_state.get("baseline_linkage"))
    has_risk = bool(st.session_state.get("baseline_risk"))
    has_mit = bool(st.session_state.get("mitigation_results"))
    has_comp = bool(st.session_state.get("mitigated_risk") and st.session_state.get("utility_results"))
    has_rep = bool(st.session_state.get("pdf_report"))
    return {
        "Step 1: Upload Datasets": has_data,
        "Step 2: Review Datasets": has_data,
        "Step 3: Column Mappings": has_map,
        "Step 4: PII Detection": has_pii,
        "Step 5: Cross-Dataset Linkage": has_link,
        "Step 6: Privacy Risk Analysis": has_risk,
        "Step 7: Apply Mitigation": has_mit,
        "Step 8: Compare Results": has_comp,
        "Step 9: Export Report": has_rep,
    }


def is_advanced_mode() -> bool:
    return str(st.session_state.get("ui_mode", "Simple Mode (Guided)")).startswith("Advanced")


def _persist_history(
    assessment_name: str,
    datasets: Dict[str, pd.DataFrame],
    orig_risk: Dict[str, Any],
    mit_risk: Optional[Dict[str, Any]] = None,
    utility_results: Optional[Dict[str, Any]] = None,
    mitigation_config: Optional[Dict[str, Any]] = None,
) -> Any:
    """Save metadata-only analysis history to Supabase (when signed in) or local SQLite fallback."""
    auth_user = st.session_state.get("auth_user")
    at = st.session_state.get("auth_access_token", "")
    rt = st.session_state.get("auth_refresh_token", "")
    if auth_user and at and rt:
        rec_id = save_user_analysis(
            access_token=at,
            refresh_token=rt,
            user_profile=auth_user,
            dataset_name=assessment_name,
            datasets=datasets,
            orig_risk=orig_risk,
            mit_risk=mit_risk,
            utility_results=utility_results,
        )
        st.session_state.pop("user_history_cache", None)
        return rec_id
    return save_assessment(
        assessment_name=assessment_name,
        datasets=datasets,
        orig_risk=orig_risk,
        mit_risk=mit_risk,
        utility_results=utility_results,
        mitigation_config=mitigation_config,
    )


def reset_workspace_state() -> None:
    """Clear active loaded datasets, cached analysis/reports, and uploader state without logging out."""
    from pathlib import Path

    # Remove any temporary SQLite copies cached during this session
    for k in list(st.session_state.keys()):
        if str(k).startswith("chat_sq_tmp_") or str(k).startswith("sqlite_tmp_"):
            tmp_val = st.session_state.pop(k, None)
            if tmp_val:
                try:
                    Path(str(tmp_val)).unlink(missing_ok=True)
                except Exception:
                    pass

    st.session_state.datasets = {}
    st.session_state.dataset_formats = {}
    st.session_state.column_map = {}
    st.session_state.column_roles = {}
    st.session_state.custom_linkage_keys = []
    st.session_state.sample_expected = None
    st.session_state.assessment_name = "New Privacy Assessment"
    st.session_state.baseline_pii = None
    st.session_state.baseline_linkage = None
    st.session_state.baseline_risk = None
    st.session_state.mitigation_results = None
    st.session_state.mitigated_pii = None
    st.session_state.mitigated_linkage = None
    st.session_state.mitigated_risk = None
    st.session_state.utility_results = None
    st.session_state.pdf_report = None
    st.session_state.anonymized_zip_bytes = None
    st.session_state.pipeline_cache = {}
    st.session_state.last_pipeline_fingerprint = None
    st.session_state.last_mitigation_fingerprint = None
    st.session_state.last_report_sig = None
    st.session_state.last_chat_upload_sig = None
    # Bump uploader nonce so Streamlit clears files retained inside st.file_uploader
    st.session_state.chat_uploader_nonce = int(st.session_state.get("chat_uploader_nonce", 0)) + 1
    st.session_state.initialized = True


def perform_logout() -> None:
    """Revoke Supabase session and wipe all user-specific session data safely."""
    from modules.auth_manager import sign_out_user

    user = st.session_state.get("auth_user") or {}
    sign_out_user(
        st.session_state.get("auth_access_token", ""),
        st.session_state.get("auth_refresh_token", ""),
        user_id=str(user.get("id", "")),
        email=str(user.get("email", "")),
    )
    for k in list(st.session_state.keys()):
        st.session_state.pop(k, None)
    st.session_state.auth_flash_success = "You have been logged out securely."


def run_baseline_pipeline(save_history: bool = False) -> None:
    datasets: Dict[str, pd.DataFrame] = st.session_state.datasets
    if not datasets:
        return
    if "column_map" not in st.session_state or set(st.session_state.column_map.keys()) != set(datasets.keys()):
        st.session_state.column_map = build_common_column_map(datasets)
    if "column_roles" not in st.session_state or set(st.session_state.column_roles.keys()) != set(datasets.keys()):
        st.session_state.column_roles = build_column_roles_map(datasets)

    cmap = st.session_state.column_map
    k_thresh = int(st.session_state.get("k_threshold", DEFAULT_K_THRESHOLD))
    l_thresh = int(st.session_state.get("l_threshold", DEFAULT_L_THRESHOLD))
    weights = st.session_state.get("risk_weights", DEFAULT_RISK_WEIGHTS)
    custom_keys = st.session_state.get("custom_linkage_keys") or None

    # Incorporate any user-marked Quasi-Identifiers from intelligent column role overrides
    roles_map = st.session_state.get("column_roles", {})
    override_qis = set(st.session_state.get("selected_qis", DEFAULT_QUASI_IDENTIFIERS))
    for ds_name, rdict in roles_map.items():
        for col, role in rdict.items():
            canon = cmap.get(ds_name, {}).get(col, col)
            if role == "Quasi-Identifier":
                override_qis.add(canon)
            elif role == "Non-Sensitive Attribute" and canon in override_qis:
                # Only drop if not flagged QI elsewhere
                still_qi = any(
                    roles_map.get(other_ds, {}).get(other_col) == "Quasi-Identifier"
                    for other_ds, od in cmap.items()
                    for other_col, ocan in od.items()
                    if ocan == canon
                )
                if not still_qi:
                    override_qis.discard(canon)

    pii_res = detect_pii_across_datasets(datasets)
    # Reflect manual Direct Identifier overrides into direct PII tracking
    for ds_name, rdict in roles_map.items():
        manual_direct = [c for c, r in rdict.items() if r == "Direct Identifier"]
        if manual_direct:
            existing = set(pii_res["dataset_direct_pii_cols"].get(ds_name, []))
            pii_res["dataset_direct_pii_cols"][ds_name] = sorted(existing.union(manual_direct))

    link_res = run_cross_dataset_linkage(
        datasets,
        column_map=cmap,
        k_threshold=k_thresh,
        custom_key_cols=custom_keys,
    )
    risk_res = assess_privacy_risk(
        datasets,
        pii_results=pii_res,
        linkage_results=link_res,
        column_map=cmap,
        k_threshold=k_thresh,
        l_threshold=l_thresh,
        weights=weights,
        selected_qis=sorted(override_qis),
    )

    st.session_state.baseline_pii = pii_res
    st.session_state.baseline_linkage = link_res
    st.session_state.baseline_risk = risk_res

    if save_history:
        _persist_history(
            assessment_name=st.session_state.get("assessment_name", "Privacy Assessment"),
            datasets=datasets,
            orig_risk=risk_res,
        )


def run_mitigation_pipeline(cfg: MitigationConfig, save_history: bool = True, force: bool = False) -> bool:
    """Run privacy mitigation and return True if executed, False if reused from cache."""
    datasets: Dict[str, pd.DataFrame] = st.session_state.datasets
    if not datasets:
        return False

    mit_fp = get_active_fingerprint(datasets=datasets, mit_cfg=cfg)
    if (
        not force
        and st.session_state.get("mitigated_risk") is not None
        and st.session_state.get("utility_results") is not None
        and st.session_state.get("last_mitigation_fingerprint") == mit_fp
    ):
        return False

    # Ensure baseline exists
    if not st.session_state.get("baseline_risk"):
        run_baseline_pipeline(save_history=False)

    baseline_pii = st.session_state.baseline_pii
    baseline_risk = st.session_state.baseline_risk

    mit_res = apply_mitigation(datasets, pii_results=baseline_pii, config=cfg)
    mit_datasets = mit_res["mitigated_datasets"]
    mit_cmap = build_common_column_map(mit_datasets)

    mit_pii = detect_pii_across_datasets(mit_datasets)
    mit_link = run_cross_dataset_linkage(mit_datasets, column_map=mit_cmap, k_threshold=cfg.k_threshold)
    mit_risk = assess_privacy_risk(
        mit_datasets,
        pii_results=mit_pii,
        linkage_results=mit_link,
        column_map=mit_cmap,
        k_threshold=cfg.k_threshold,
        l_threshold=int(st.session_state.get("l_threshold", DEFAULT_L_THRESHOLD)),
        weights=st.session_state.get("risk_weights", DEFAULT_RISK_WEIGHTS),
        selected_qis=st.session_state.get("selected_qis", DEFAULT_QUASI_IDENTIFIERS),
    )
    utility_res = analyze_data_utility(datasets, mit_datasets)
    zip_bytes = build_anonymized_zip_bytes(mit_datasets)

    st.session_state.mitigation_results = mit_res
    st.session_state.mitigated_pii = mit_pii
    st.session_state.mitigated_linkage = mit_link
    st.session_state.mitigated_risk = mit_risk
    st.session_state.utility_results = utility_res
    st.session_state.anonymized_zip_bytes = zip_bytes
    st.session_state.last_mitigation_fingerprint = mit_fp

    # Clear stale PDF if mitigation configuration/output changed
    if st.session_state.get("last_pipeline_fingerprint") != mit_fp:
        st.session_state.pdf_report = None
        st.session_state.last_report_sig = None

    if save_history:
        _persist_history(
            assessment_name=st.session_state.get("assessment_name", "Mitigated Assessment"),
            datasets=datasets,
            orig_risk=baseline_risk,
            mit_risk=mit_risk,
            utility_results=utility_res,
            mitigation_config=_mit_cfg_to_dict(cfg),
        )
    return True


def run_full_auto_pipeline(
    datasets: Dict[str, pd.DataFrame],
    dataset_formats: Optional[Dict[str, str]] = None,
    assessment_name: Optional[str] = None,
    sample_expected: Any = None,
    mit_cfg: Optional[MitigationConfig] = None,
    column_map: Optional[Dict[str, Dict[str, str]]] = None,
    column_roles: Optional[Dict[str, Dict[str, str]]] = None,
    custom_linkage_keys: Optional[list[str]] = None,
    force: bool = False,
    save_history: bool = True,
) -> Dict[str, Any]:
    """Execute the full privacy pipeline in one go with strict fingerprint idempotency.

    Runs: profile/mapping -> PII scan -> linkage -> baseline risk -> balanced mitigation ->
    post-mitigation risk -> utility analysis -> executive PDF -> ZIP bundle -> 1 SQLite row.
    If identical datasets + config were already processed, immediately restores cached outputs
    without re-running algorithms, creating duplicate PDFs, or inserting duplicate SQLite rows.
    """
    if not datasets:
        return {"reused": False, "fingerprint": "", "history_id": None, "pdf_path": None}

    k_val = int(mit_cfg.k_threshold) if mit_cfg is not None else int(st.session_state.get("k_threshold", DEFAULT_K_THRESHOLD))
    save_disk = bool(st.session_state.get("save_datasets_to_disk", False))
    cfg = mit_cfg if mit_cfg is not None else MitigationConfig(k_threshold=k_val, save_processed=save_disk)
    cmap = column_map if column_map is not None else build_common_column_map(datasets)
    roles = column_roles if column_roles is not None else build_column_roles_map(datasets)
    ckeys = list(custom_linkage_keys) if custom_linkage_keys is not None else []
    fmt_map = dict(dataset_formats) if dataset_formats is not None else {k: "Tabular" for k in datasets}
    label = assessment_name or st.session_state.get("assessment_name", "Automated Privacy Assessment")

    fp = get_active_fingerprint(
        datasets=datasets,
        mit_cfg=cfg,
        column_map=cmap,
        column_roles=roles,
        custom_linkage_keys=ckeys,
    )

    cache: Dict[str, Dict[str, Any]] = st.session_state.setdefault("pipeline_cache", {})
    if not force and fp in cache:
        cached = cache[fp]
        st.session_state.datasets = cached["datasets"]
        st.session_state.dataset_formats = cached["dataset_formats"]
        st.session_state.column_map = cached["column_map"]
        st.session_state.column_roles = cached["column_roles"]
        st.session_state.custom_linkage_keys = cached["custom_linkage_keys"]
        st.session_state.sample_expected = cached["sample_expected"]
        st.session_state.assessment_name = cached["assessment_name"]
        st.session_state.k_threshold = int(cfg.k_threshold)
        st.session_state.baseline_pii = cached["baseline_pii"]
        st.session_state.baseline_linkage = cached["baseline_linkage"]
        st.session_state.baseline_risk = cached["baseline_risk"]
        st.session_state.mitigation_results = cached["mitigation_results"]
        st.session_state.mitigated_pii = cached["mitigated_pii"]
        st.session_state.mitigated_linkage = cached["mitigated_linkage"]
        st.session_state.mitigated_risk = cached["mitigated_risk"]
        st.session_state.utility_results = cached["utility_results"]
        st.session_state.pdf_report = cached["pdf_report"]
        st.session_state.anonymized_zip_bytes = cached["anonymized_zip_bytes"]
        st.session_state.last_pipeline_fingerprint = fp
        st.session_state.last_mitigation_fingerprint = fp
        st.session_state.last_report_sig = cached["report_sig"]
        return {
            "reused": True,
            "fingerprint": fp,
            "history_id": cached.get("history_id"),
            "pdf_path": cached["pdf_report"].get("saved_path"),
        }

    # Execute end-to-end once
    st.session_state.datasets = datasets
    st.session_state.dataset_formats = fmt_map
    st.session_state.column_map = cmap
    st.session_state.column_roles = roles
    st.session_state.custom_linkage_keys = ckeys
    st.session_state.sample_expected = sample_expected
    st.session_state.assessment_name = label
    st.session_state.k_threshold = int(cfg.k_threshold)

    run_baseline_pipeline(save_history=False)
    run_mitigation_pipeline(cfg, save_history=False, force=True)

    active_accent = get_active_theme_accent()
    rep = generate_pdf_report(
        assessment_name=label,
        datasets=datasets,
        pii_results=st.session_state.baseline_pii,
        linkage_results=st.session_state.baseline_linkage,
        orig_risk=st.session_state.baseline_risk,
        mitigation_results=st.session_state.mitigation_results,
        mit_risk=st.session_state.mitigated_risk,
        utility_results=st.session_state.utility_results,
        save_to_disk=True,
        include_charts=True,
        include_pii_details=True,
        include_vulnerable_sample=False,
        include_dpdp_checklist=True,
        theme_accent=active_accent,
    )
    rep["fingerprint"] = fp
    st.session_state.pdf_report = rep

    report_sig = (fp, label, "", "", True, True, True, False, active_accent)
    st.session_state.last_pipeline_fingerprint = fp
    st.session_state.last_mitigation_fingerprint = fp
    st.session_state.last_report_sig = report_sig

    history_id = None
    if save_history:
        history_id = _persist_history(
            assessment_name=label,
            datasets=datasets,
            orig_risk=st.session_state.baseline_risk,
            mit_risk=st.session_state.mitigated_risk,
            utility_results=st.session_state.utility_results,
            mitigation_config=_mit_cfg_to_dict(cfg),
        )

    cache[fp] = {
        "datasets": datasets,
        "dataset_formats": fmt_map,
        "column_map": cmap,
        "column_roles": roles,
        "custom_linkage_keys": ckeys,
        "sample_expected": sample_expected,
        "assessment_name": label,
        "baseline_pii": st.session_state.baseline_pii,
        "baseline_linkage": st.session_state.baseline_linkage,
        "baseline_risk": st.session_state.baseline_risk,
        "mitigation_results": st.session_state.mitigation_results,
        "mitigated_pii": st.session_state.mitigated_pii,
        "mitigated_linkage": st.session_state.mitigated_linkage,
        "mitigated_risk": st.session_state.mitigated_risk,
        "utility_results": st.session_state.utility_results,
        "pdf_report": rep,
        "anonymized_zip_bytes": st.session_state.anonymized_zip_bytes,
        "report_sig": report_sig,
        "history_id": history_id,
    }
    return {
        "reused": False,
        "fingerprint": fp,
        "history_id": history_id,
        "pdf_path": rep.get("saved_path"),
    }
