"""Cybersecurity-themed Login, Sign Up, and Password Recovery UI for Project Blackout."""

from __future__ import annotations

import streamlit as st

from config import HACKATHON, PROJECT_NAME, PS_CODE, TRACK
from modules.auth_manager import (
    exchange_recovery_code,
    is_supabase_configured,
    request_password_reset,
    sign_in_user,
    sign_up_user,
    update_user_password,
)


def _inject_auth_css() -> None:
    st.markdown(
        """
        <style>
        .stApp {
            background-color: #04070F;
            background-image:
                radial-gradient(circle at 15% 15%, rgba(6, 182, 212, 0.14), transparent 38%),
                radial-gradient(circle at 85% 18%, rgba(30, 64, 175, 0.16), transparent 40%),
                linear-gradient(rgba(6, 182, 212, 0.045) 1px, transparent 1px),
                linear-gradient(90deg, rgba(6, 182, 212, 0.045) 1px, transparent 1px);
            background-size: 100% 100%, 100% 100%, 40px 40px, 40px 40px;
            color: #F8FAFC;
        }
        header[data-testid="stHeader"] { background: transparent; }
        [data-testid="stSidebar"] { display: none; }
        [data-testid="stSidebarCollapsedControl"], [data-testid="collapsedControl"] { display: none; }

        .pb-auth-brand {
            text-align: center;
            padding: 18px 16px 8px 16px;
            margin-bottom: 14px;
        }
        .pb-auth-logo {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 58px;
            height: 58px;
            border-radius: 16px;
            background: linear-gradient(145deg, rgba(6,182,212,0.22), rgba(15,23,42,0.92));
            border: 1px solid rgba(34,211,238,0.45);
            box-shadow: 0 0 28px rgba(6,182,212,0.22);
            margin-bottom: 10px;
        }
        .pb-auth-title {
            font-size: 1.95rem;
            font-weight: 800;
            letter-spacing: 0.08em;
            background: linear-gradient(90deg, #F8FAFC 0%, #67E8F9 55%, #38BDF8 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin: 0;
        }
        .pb-auth-tagline {
            color: #67E8F9;
            font-size: 0.96rem;
            font-weight: 600;
            letter-spacing: 0.16em;
            text-transform: uppercase;
            margin-top: 4px;
        }
        .pb-auth-sub {
            color: #94A3B8;
            font-size: 0.84rem;
            margin-top: 6px;
        }
        .pb-auth-card {
            background: linear-gradient(165deg, rgba(11,18,36,0.94), rgba(6,10,20,0.96));
            border: 1px solid rgba(34,211,238,0.28);
            border-radius: 16px;
            padding: 20px 22px 16px 22px;
            box-shadow: 0 18px 46px rgba(0,0,0,0.55);
        }
        .pb-auth-foot {
            text-align: center;
            color: #64748B;
            font-size: 0.77rem;
            margin-top: 14px;
            line-height: 1.5;
        }
        button[kind="primary"] {
            background: linear-gradient(90deg, #0891B2, #06B6D4) !important;
            border: 1px solid rgba(34,211,238,0.55) !important;
            border-radius: 999px !important;
            color: #031016 !important;
            font-weight: 800 !important;
            letter-spacing: 0.03em !important;
            box-shadow: 0 6px 20px rgba(6,182,212,0.28) !important;
        }
        button[kind="primary"]:hover {
            filter: brightness(1.08);
        }
        .stTabs [data-baseweb="tab-list"] {
            gap: 6px;
            justify-content: center;
            margin-bottom: 12px;
        }
        .stTabs [data-baseweb="tab"] {
            border-radius: 999px;
            padding: 6px 18px;
            color: #CBD5E1;
            font-weight: 600;
        }
        .stTabs [aria-selected="true"] {
            background: rgba(6,182,212,0.16) !important;
            color: #67E8F9 !important;
            border: 1px solid rgba(34,211,238,0.40) !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_brand_header() -> None:
    shield_svg = (
        '<svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="#22D3EE" '
        'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        '<rect x="9" y="10" width="6" height="5" rx="1"/>'
        '<path d="M10 10V8a2 2 0 1 1 4 0v2"/>'
        '</svg>'
    )
    st.markdown(
        f"""
        <div class="pb-auth-brand">
            <div class="pb-auth-logo">{shield_svg}</div>
            <div class="pb-auth-title">{PROJECT_NAME}</div>
            <div class="pb-auth-tagline">Detect. Analyse. Protect.</div>
            <div class="pb-auth-sub">Cross-Dataset Re-identification Risk Detection Platform · {HACKATHON} · {TRACK} ({PS_CODE})</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _store_authenticated_session(result: dict, remember_session: bool = True) -> None:
    st.session_state.auth_user = result["user"]
    st.session_state.auth_access_token = result["access_token"]
    st.session_state.auth_refresh_token = result["refresh_token"]
    st.session_state.auth_remember_session = bool(remember_session)
    st.session_state.auth_recovery_mode = False
    # Force fresh user-scoped Supabase history fetch after sign-in
    st.session_state.pop("user_history_cache", None)
    st.session_state.pop("chat_messages", None)


def _render_unconfigured_notice() -> None:
    st.markdown('<div class="pb-auth-card">', unsafe_allow_html=True)
    st.error("Supabase Authentication is not configured yet.")
    st.markdown(
        """
        To enable secure Login, Sign Up, Forgot Password, and Row Level Security (RLS), add your
        **public Supabase Project URL & Anon Key** (*never* the `service_role` key):

        1. **Run the database SQL schema** (`supabase/schema.sql`) in **Supabase Dashboard → SQL Editor**.
        2. **Local development:** copy `.streamlit/secrets.toml.example` to `.streamlit/secrets.toml` and fill in:
           ```toml
           [supabase]
           url = "https://YOUR-PROJECT-REF.supabase.co"
           anon_key = "YOUR-SUPABASE-ANON-KEY"
           redirect_url = "https://projectblackout1.streamlit.app/"
           ```
        3. **Streamlit Community Cloud:** open **Manage app → Settings → Secrets** and paste those exact 3 lines.
        4. **Restart / Rerun** this page — the Login & Sign Up portal activates immediately.
        """
    )
    st.markdown("</div>", unsafe_allow_html=True)


def _render_password_recovery_screen() -> None:
    st.markdown('<div class="pb-auth-card">', unsafe_allow_html=True)
    st.markdown("### Set a New Password")
    st.caption(f"Recovery verified for **{st.session_state.get('recovery_email', 'your account')}**.")
    show_pw = st.checkbox("Show password", key="rec_show_pw")
    pw_type = "default" if show_pw else "password"
    new_pw = st.text_input("New Password", type=pw_type, placeholder="8+ chars, upper, lower & number", key="rec_new_pw")
    conf_pw = st.text_input("Confirm New Password", type=pw_type, placeholder="Re-enter new password", key="rec_conf_pw")
    c1, c2 = st.columns([1.4, 1.0])
    if c1.button("Update Password", type="primary", width="stretch"):
        res = update_user_password(
            st.session_state.get("recovery_access_token", ""),
            st.session_state.get("recovery_refresh_token", ""),
            new_pw,
            conf_pw,
        )
        if res["ok"]:
            st.success(res["message"])
            for k in ("auth_recovery_mode", "recovery_access_token", "recovery_refresh_token", "recovery_email"):
                st.session_state.pop(k, None)
        else:
            st.error(res["message"])
    if c2.button("Back to Login", width="stretch"):
        for k in ("auth_recovery_mode", "recovery_access_token", "recovery_refresh_token", "recovery_email"):
            st.session_state.pop(k, None)
        st.rerun()
    st.markdown("</div>", unsafe_allow_html=True)


def render_auth_gate() -> None:
    """Render the full-page authentication gate until a valid user session is established."""
    _inject_auth_css()

    # Handle incoming Supabase PKCE password recovery redirect (?code=...)
    qp_code = st.query_params.get("code")
    if qp_code and not st.session_state.get("auth_recovery_mode"):
        if is_supabase_configured():
            res = exchange_recovery_code(str(qp_code))
            st.query_params.clear()
            if res["ok"]:
                st.session_state.auth_recovery_mode = True
                st.session_state.recovery_access_token = res["access_token"]
                st.session_state.recovery_refresh_token = res["refresh_token"]
                st.session_state.recovery_email = res["email"]
                st.rerun()
            else:
                st.session_state.auth_flash_error = res["message"]

    _, center, _ = st.columns([1.05, 1.55, 1.05])
    with center:
        _render_brand_header()

        if st.session_state.get("auth_flash_error"):
            st.error(st.session_state.pop("auth_flash_error"))
        if st.session_state.get("auth_flash_success"):
            st.success(st.session_state.pop("auth_flash_success"))

        if not is_supabase_configured():
            _render_unconfigured_notice()
            return

        if st.session_state.get("auth_recovery_mode"):
            _render_password_recovery_screen()
            return

        st.markdown('<div class="pb-auth-card">', unsafe_allow_html=True)
        tab_login, tab_signup, tab_forgot = st.tabs(["Login", "Sign Up", "Forgot Password"])

        # --- TAB 1: LOGIN ---
        with tab_login:
            show_login_pw = st.checkbox("Show password", key="login_show_pw")
            with st.form("pb_login_form", clear_on_submit=False):
                login_email = st.text_input("Email address", placeholder="analyst@organization.com", key="login_email")
                login_pw = st.text_input(
                    "Password",
                    type="default" if show_login_pw else "password",
                    placeholder="Enter your password",
                    key="login_pw",
                )
                remember = st.checkbox(
                    "Remember session during browser visit",
                    value=True,
                    help=(
                        "Keeps your Supabase JWT session active across reruns and page switches until you click Logout "
                        "or the token expires. Project Blackout never stores plain-text passwords or exposes tokens in URLs."
                    ),
                )
                submitted = st.form_submit_button("Sign In to Blackout", type="primary", width="stretch")

            if submitted:
                with st.spinner("Verifying credentials with Supabase Auth..."):
                    res = sign_in_user(login_email, login_pw)
                if res["ok"]:
                    _store_authenticated_session(res, remember_session=remember)
                    st.rerun()
                else:
                    st.error(res["message"])

        # --- TAB 2: SIGN UP ---
        with tab_signup:
            st.caption("New accounts are always created with standard **USER** privileges. Admin access is assigned only by database administrators.")
            show_su_pw = st.checkbox("Show passwords", key="signup_show_pw")
            su_pw_type = "default" if show_su_pw else "password"
            with st.form("pb_signup_form", clear_on_submit=False):
                su_name = st.text_input("Full name", placeholder="e.g., Priya Nair", key="su_name")
                su_email = st.text_input("Email address", placeholder="you@organization.com", key="su_email")
                su_pw = st.text_input(
                    "Password",
                    type=su_pw_type,
                    placeholder="Min 8 chars, upper, lower & number",
                    key="su_pw",
                )
                su_conf = st.text_input(
                    "Confirm password",
                    type=su_pw_type,
                    placeholder="Re-enter your password",
                    key="su_conf",
                )
                su_submit = st.form_submit_button("Create Free Account", type="primary", width="stretch")

            if su_submit:
                with st.spinner("Creating your secure account..."):
                    res = sign_up_user(su_name, su_email, su_pw, su_conf)
                if res["ok"]:
                    if res.get("needs_email_confirm"):
                        st.success(res["message"])
                    else:
                        _store_authenticated_session(res, remember_session=True)
                        st.rerun()
                else:
                    st.error(res["message"])

        # --- TAB 3: FORGOT PASSWORD ---
        with tab_forgot:
            st.caption("Enter your registered email to receive a secure password recovery link via Supabase Auth.")
            with st.form("pb_forgot_form", clear_on_submit=False):
                fp_email = st.text_input("Registered email address", placeholder="you@organization.com", key="fp_email")
                fp_submit = st.form_submit_button("Send Recovery Link", type="primary", width="stretch")
            if fp_submit:
                with st.spinner("Requesting password recovery email..."):
                    res = request_password_reset(fp_email)
                if res["ok"]:
                    st.success(res["message"])
                else:
                    st.error(res["message"])

        st.markdown("</div>", unsafe_allow_html=True)

        st.markdown(
            """
            <div class="pb-auth-foot">
                Secured with <b>Supabase Auth</b> &amp; PostgreSQL <b>Row Level Security (RLS)</b> · Zero plain-text passwords<br>
                Synthetic or approved benchmark datasets only · Uploaded files remain in memory unless you opt in to save
            </div>
            """,
            unsafe_allow_html=True,
        )
