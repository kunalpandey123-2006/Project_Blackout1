"""Supabase Authentication, RBAC Profile & RLS History Manager for Project Blackout.

Security guarantees:
- Credentials are read strictly from Streamlit secrets (`[supabase]`) or environment variables.
- Never hardcodes API keys, passwords, or service_role keys.
- Public registration NEVER accepts or assigns the 'admin' role (DB trigger enforces 'user').
- Raw passwords are never logged, stored, or persisted in session state.
- Authenticated PostgREST requests carry the user's JWT so PostgreSQL RLS enforces access.
"""

from __future__ import annotations

import os
import re
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import pandas as pd

EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
MIN_PASSWORD_LEN = 8

# Thread-safe one-time-use PKCE verifier store for OAuth round-trips inside Streamlit
_PKCE_LOCK = threading.Lock()
_PKCE_VERIFIERS: Dict[str, Tuple[str, float]] = {}
_PKCE_TTL_SECONDS = 600
_PKCE_MAX_ENTRIES = 1000


def _store_pkce_verifier(state_id: str, verifier: str) -> None:
    now = time.time()
    with _PKCE_LOCK:
        expired = [k for k, (_, exp) in _PKCE_VERIFIERS.items() if exp <= now]
        for k in expired:
            _PKCE_VERIFIERS.pop(k, None)
        if len(_PKCE_VERIFIERS) >= _PKCE_MAX_ENTRIES:
            oldest_key = min(_PKCE_VERIFIERS, key=lambda k: _PKCE_VERIFIERS[k][1])
            _PKCE_VERIFIERS.pop(oldest_key, None)
        _PKCE_VERIFIERS[state_id] = (verifier, now + _PKCE_TTL_SECONDS)


def _pop_pkce_verifier(state_id: str) -> Optional[str]:
    if not state_id:
        return None
    now = time.time()
    with _PKCE_LOCK:
        entry = _PKCE_VERIFIERS.pop(state_id, None)
    if not entry:
        return None
    verifier, expires_at = entry
    if expires_at <= now:
        return None
    return verifier


def _append_query_param(url: str, key: str, value: str) -> str:
    parsed = urlparse(url)
    pairs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k != key]
    pairs.append((key, value))
    return urlunparse(parsed._replace(query=urlencode(pairs)))


# ---------------------------------------------------------------------------
# Configuration (Secrets / Environment only — zero hardcoded keys)
# ---------------------------------------------------------------------------
def get_supabase_config() -> Tuple[str, str, str]:
    """Return (url, anon_key, redirect_url) from Streamlit secrets or env vars."""
    url = ""
    anon_key = ""
    redirect_url = ""

    try:
        import streamlit as st

        sec = st.secrets.get("supabase", {})
        if sec:
            url = str(sec.get("url", "") or "").strip()
            anon_key = str(sec.get("anon_key", "") or sec.get("key", "") or "").strip()
            redirect_url = str(sec.get("redirect_url", "") or "").strip()
    except Exception:
        # Running outside Streamlit runtime (e.g., pytest) or no secrets file present
        pass

    if not url:
        url = os.environ.get("SUPABASE_URL", "").strip()
    if not anon_key:
        anon_key = os.environ.get("SUPABASE_ANON_KEY", "").strip() or os.environ.get("SUPABASE_KEY", "").strip()
    if not redirect_url:
        redirect_url = os.environ.get("SUPABASE_REDIRECT_URL", "").strip()

    # Reject placeholder template values cleanly
    if "YOUR-PROJECT-REF" in url.upper() or "YOUR-SUPABASE-" in anon_key.upper():
        return "", "", ""
    # Defensively strip /rest/v1 suffix if pasted from API base path
    clean_url = url.rstrip("/")
    if clean_url.lower().endswith("/rest/v1"):
        clean_url = clean_url[:-8]
    return clean_url, anon_key, redirect_url


def is_supabase_configured() -> bool:
    url, anon_key, _ = get_supabase_config()
    return bool(url and anon_key)


def create_supabase_client(access_token: str = "", refresh_token: str = ""):
    """Instantiate a Supabase client scoped to the anon key (and user JWT if provided)."""
    url, anon_key, _ = get_supabase_config()
    if not (url and anon_key):
        raise RuntimeError(
            "Supabase credentials are not configured. Set [supabase] url & anon_key in "
            ".streamlit/secrets.toml (or Streamlit Cloud App Settings -> Secrets)."
        )
    from supabase import create_client

    client = create_client(url, anon_key)
    if access_token and refresh_token:
        client.auth.set_session(access_token, refresh_token)
    return client


# ---------------------------------------------------------------------------
# Pure Input Validation (easy to unit test)
# ---------------------------------------------------------------------------
def validate_email(email: str) -> Tuple[bool, str]:
    clean = (email or "").strip().lower()
    if not clean:
        return False, "Please enter an email address."
    if not EMAIL_PATTERN.match(clean):
        return False, "Please enter a valid email address (e.g., name@domain.com)."
    return True, ""


def validate_password_strength(password: str) -> Tuple[bool, str]:
    pw = password or ""
    if len(pw) < MIN_PASSWORD_LEN:
        return False, f"Password must be at least {MIN_PASSWORD_LEN} characters long."
    if not any(ch.isupper() for ch in pw):
        return False, "Password must include at least one uppercase letter."
    if not any(ch.islower() for ch in pw):
        return False, "Password must include at least one lowercase letter."
    if not any(ch.isdigit() for ch in pw):
        return False, "Password must include at least one number."
    return True, ""


def validate_signup_inputs(full_name: str, email: str, password: str, confirm_password: str) -> Tuple[bool, str]:
    name = (full_name or "").strip()
    if len(name) < 2:
        return False, "Please enter your full name (at least 2 characters)."
    ok, msg = validate_email(email)
    if not ok:
        return False, msg
    ok, msg = validate_password_strength(password)
    if not ok:
        return False, msg
    if password != (confirm_password or ""):
        return False, "Password and Confirm Password do not match."
    return True, ""


def _friendly_auth_error(exc: Exception) -> str:
    """Convert raw Supabase/HTTP exceptions into safe, user-friendly messages without leaking secrets."""
    raw = str(exc) or exc.__class__.__name__
    low = raw.lower()
    if "invalid login credentials" in low or "invalid email or password" in low:
        return "Invalid email or password. Please check your credentials and try again."
    if "email not confirmed" in low:
        return "Please verify your email address first using the confirmation link sent to your inbox."
    if "already registered" in low or "already exists" in low or "user already" in low:
        return "An account with this email already exists. Try signing in or using Forgot Password."
    if "rate limit" in low or "too many requests" in low:
        return "Too many requests in a short time. Please wait a minute and try again."
    if "weak password" in low or "password should be" in low:
        return "Password does not meet security requirements. Use 8+ chars with upper, lower, and a digit."
    if "expired" in low or "invalid" in low and "token" in low:
        return "The recovery link or token has expired or is invalid. Please request a new reset email."
    if "forbidden" in low:
        return "You do not have permission to perform this action."
    return f"Authentication error: {raw}"


def _extract_profile_dict(raw: Optional[Dict[str, Any]], user_id: str, email: str, fallback_name: str = "") -> Dict[str, Any]:
    if raw:
        return {
            "id": str(raw.get("id") or user_id),
            "full_name": str(raw.get("full_name") or fallback_name or email.split("@")[0]),
            "email": str(raw.get("email") or email).lower(),
            "role": str(raw.get("role") or "user").lower(),
            "is_active": bool(raw.get("is_active", True)),
            "created_at": str(raw.get("created_at") or ""),
        }
    return {
        "id": str(user_id),
        "full_name": fallback_name or email.split("@")[0],
        "email": email.lower(),
        "role": "user",
        "is_active": True,
        "created_at": "",
    }


def _safe_user_attr(user_obj: Any, attr: str, default: Any = None) -> Any:
    if isinstance(user_obj, dict):
        return user_obj.get(attr, default)
    return getattr(user_obj, attr, default)


# ---------------------------------------------------------------------------
# Auth Operations
# ---------------------------------------------------------------------------
def sign_up_user(full_name: str, email: str, password: str, confirm_password: str) -> Dict[str, Any]:
    """Register a new standard USER via Supabase Auth (never accepts role from client)."""
    ok, msg = validate_signup_inputs(full_name, email, password, confirm_password)
    if not ok:
        return {"ok": False, "message": msg}

    clean_name = full_name.strip()
    clean_email = email.strip().lower()
    _, _, redirect_url = get_supabase_config()

    try:
        client = create_supabase_client()
        payload: Dict[str, Any] = {
            "email": clean_email,
            "password": password,
            "options": {"data": {"full_name": clean_name}},
        }
        if redirect_url:
            payload["options"]["email_redirect_to"] = redirect_url

        res = client.auth.sign_up(payload)
        user = _safe_user_attr(res, "user")
        session = _safe_user_attr(res, "session")

        if user is None:
            return {"ok": False, "message": "Registration failed. Please try again."}

        user_id = str(_safe_user_attr(user, "id", ""))
        identities = _safe_user_attr(user, "identities", None)
        if identities is not None and len(identities) == 0:
            return {
                "ok": False,
                "message": "An account with this email already exists. Please log in or reset your password.",
            }

        if session:
            access_token = str(_safe_user_attr(session, "access_token", ""))
            refresh_token = str(_safe_user_attr(session, "refresh_token", ""))
            profile = fetch_user_profile(user_id, access_token, refresh_token, clean_email, clean_name)
            log_activity(access_token, refresh_token, user_id, clean_email, "signup", "New user registered (auto-login)")
            return {
                "ok": True,
                "needs_email_confirm": False,
                "message": "Account created successfully! Welcome to Project Blackout.",
                "user": profile,
                "access_token": access_token,
                "refresh_token": refresh_token,
            }

        return {
            "ok": True,
            "needs_email_confirm": True,
            "message": "Account created! Check your email inbox to confirm your address before signing in.",
        }
    except Exception as exc:
        return {"ok": False, "message": _friendly_auth_error(exc)}


def sign_in_user(email: str, password: str) -> Dict[str, Any]:
    """Authenticate an existing user via Supabase Auth and verify active account status."""
    ok, msg = validate_email(email)
    if not ok:
        return {"ok": False, "message": msg}
    if not password:
        return {"ok": False, "message": "Please enter your password."}

    clean_email = email.strip().lower()
    try:
        client = create_supabase_client()
        res = client.auth.sign_in_with_password({"email": clean_email, "password": password})
        user = _safe_user_attr(res, "user")
        session = _safe_user_attr(res, "session")
        if not (user and session):
            return {"ok": False, "message": "Invalid email or password."}

        user_id = str(_safe_user_attr(user, "id", ""))
        access_token = str(_safe_user_attr(session, "access_token", ""))
        refresh_token = str(_safe_user_attr(session, "refresh_token", ""))
        meta = _safe_user_attr(user, "user_metadata", {}) or {}
        fallback_name = str(meta.get("full_name", "") or "")

        profile = fetch_user_profile(user_id, access_token, refresh_token, clean_email, fallback_name)
        if not profile.get("is_active", True):
            try:
                client.auth.sign_out()
            except Exception:
                pass
            return {
                "ok": False,
                "message": "Your account access has been suspended by an administrator. Contact support for help.",
            }

        log_activity(access_token, refresh_token, user_id, clean_email, "login", f"Signed in as {profile['role'].upper()}")
        return {
            "ok": True,
            "message": f"Welcome back, {profile['full_name']}!",
            "user": profile,
            "access_token": access_token,
            "refresh_token": refresh_token,
        }
    except Exception as exc:
        return {"ok": False, "message": _friendly_auth_error(exc)}


def start_google_oauth() -> Dict[str, Any]:
    """Generate a Supabase Google OAuth PKCE sign-in / sign-up URL with one-time state binding."""
    _, _, redirect_url = get_supabase_config()
    base_redirect = redirect_url or "http://localhost:8501/"
    state_id = secrets.token_urlsafe(24)
    callback_url = _append_query_param(base_redirect, "pb_state", state_id)
    try:
        client = create_supabase_client()
        res = client.auth.sign_in_with_oauth(
            {
                "provider": "google",
                "options": {"redirect_to": callback_url},
            }
        )
        oauth_url = str(_safe_user_attr(res, "url", "") or "").strip()
        if not oauth_url.startswith("https://"):
            return {"ok": False, "message": "Google OAuth URL could not be generated. Check Supabase Google provider settings."}

        # Grab PKCE code_verifier generated by supabase-py so exchange works after redirect
        storage_key = getattr(client.auth, "_storage_key", "")
        storage = getattr(client.auth, "_storage", None)
        stored = storage.get_item(f"{storage_key}-code-verifier") if (storage and storage_key) else None
        if not stored:
            return {"ok": False, "message": "Could not initialize secure PKCE verifier for Google sign-in."}
        verifier, _, _ = str(stored).partition("/")
        _store_pkce_verifier(state_id, verifier)
        return {"ok": True, "url": oauth_url, "state_id": state_id}
    except Exception as exc:
        return {"ok": False, "message": _friendly_auth_error(exc)}


def complete_google_oauth(auth_code: str, state_id: str) -> Dict[str, Any]:
    """Complete Google OAuth PKCE redirect using the one-time server-side code_verifier."""
    code = (auth_code or "").strip()
    if not code:
        return {"ok": False, "message": "Missing authorization code from Google sign-in."}
    code_verifier = _pop_pkce_verifier((state_id or "").strip())
    if not code_verifier:
        return {
            "ok": False,
            "message": "Google sign-in session expired or could not be verified. Please click Continue with Google again.",
        }

    try:
        client = create_supabase_client()
        res = client.auth.exchange_code_for_session(
            {"auth_code": code, "code_verifier": code_verifier}
        )
        user = _safe_user_attr(res, "user")
        session = _safe_user_attr(res, "session")
        if not (user and session):
            return {"ok": False, "message": "Google sign-in failed to create a session. Please try again."}

        user_id = str(_safe_user_attr(user, "id", ""))
        clean_email = str(_safe_user_attr(user, "email", "") or "").strip().lower()
        access_token = str(_safe_user_attr(session, "access_token", ""))
        refresh_token = str(_safe_user_attr(session, "refresh_token", ""))
        meta = _safe_user_attr(user, "user_metadata", {}) or {}
        fallback_name = str(meta.get("full_name") or meta.get("name") or "")

        profile = fetch_user_profile(user_id, access_token, refresh_token, clean_email, fallback_name)
        if not profile.get("is_active", True):
            try:
                client.auth.sign_out()
            except Exception:
                pass
            return {
                "ok": False,
                "message": "Your account access has been suspended by an administrator. Contact support for help.",
            }

        log_activity(
            access_token,
            refresh_token,
            user_id,
            clean_email,
            "login",
            f"Signed in via Google OAuth as {profile['role'].upper()}",
        )
        return {
            "ok": True,
            "message": f"Welcome, {profile['full_name']}!",
            "user": profile,
            "access_token": access_token,
            "refresh_token": refresh_token,
        }
    except Exception as exc:
        return {"ok": False, "message": _friendly_auth_error(exc)}


def sign_out_user(access_token: str = "", refresh_token: str = "", user_id: str = "", email: str = "") -> Tuple[bool, str]:
    """Revoke the active Supabase session and log logout event."""
    if not (access_token and refresh_token):
        return True, "Signed out."
    try:
        if user_id:
            log_activity(access_token, refresh_token, user_id, email, "logout", "User signed out")
        client = create_supabase_client(access_token, refresh_token)
        client.auth.sign_out()
        return True, "Signed out successfully."
    except Exception:
        return True, "Signed out locally."


def request_password_reset(email: str) -> Dict[str, Any]:
    """Send a password recovery email via Supabase Auth."""
    ok, msg = validate_email(email)
    if not ok:
        return {"ok": False, "message": msg}

    clean_email = email.strip().lower()
    _, _, redirect_url = get_supabase_config()
    try:
        client = create_supabase_client()
        opts = {"redirect_to": redirect_url} if redirect_url else None
        if opts:
            client.auth.reset_password_for_email(clean_email, options=opts)
        else:
            client.auth.reset_password_for_email(clean_email)
        return {
            "ok": True,
            "message": (
                "If an account exists for that email, a password recovery link has been sent. "
                "Check your inbox (and spam folder)."
            ),
        }
    except Exception as exc:
        return {"ok": False, "message": _friendly_auth_error(exc)}


def exchange_recovery_code(auth_code: str) -> Dict[str, Any]:
    """Exchange a Supabase PKCE recovery code from redirect URL into a temporary recovery session."""
    if not (auth_code or "").strip():
        return {"ok": False, "message": "Missing recovery code."}
    try:
        client = create_supabase_client()
        res = client.auth.exchange_code_for_session({"auth_code": auth_code.strip()})
        session = _safe_user_attr(res, "session")
        user = _safe_user_attr(res, "user")
        if not (session and user):
            return {"ok": False, "message": "Invalid or expired recovery code."}
        return {
            "ok": True,
            "access_token": str(_safe_user_attr(session, "access_token", "")),
            "refresh_token": str(_safe_user_attr(session, "refresh_token", "")),
            "email": str(_safe_user_attr(user, "email", "")),
            "user_id": str(_safe_user_attr(user, "id", "")),
        }
    except Exception as exc:
        return {"ok": False, "message": _friendly_auth_error(exc)}


def update_user_password(
    access_token: str,
    refresh_token: str,
    new_password: str,
    confirm_password: str,
) -> Dict[str, Any]:
    """Update password inside an authenticated or recovery Supabase session."""
    ok, msg = validate_password_strength(new_password)
    if not ok:
        return {"ok": False, "message": msg}
    if new_password != (confirm_password or ""):
        return {"ok": False, "message": "New password and Confirm Password do not match."}
    try:
        client = create_supabase_client(access_token, refresh_token)
        client.auth.update_user({"password": new_password})
        return {"ok": True, "message": "Password updated successfully! Please sign in with your new password."}
    except Exception as exc:
        return {"ok": False, "message": _friendly_auth_error(exc)}


# ---------------------------------------------------------------------------
# Profile & Activity Operations (RLS-scoped to JWT)
# ---------------------------------------------------------------------------
def fetch_user_profile(
    user_id: str,
    access_token: str,
    refresh_token: str,
    email: str = "",
    fallback_name: str = "",
) -> Dict[str, Any]:
    try:
        client = create_supabase_client(access_token, refresh_token)
        resp = client.table("profiles").select("*").eq("id", user_id).limit(1).execute()
        rows = getattr(resp, "data", None) or []
        raw = rows[0] if rows else None
        return _extract_profile_dict(raw, user_id, email, fallback_name)
    except Exception:
        return _extract_profile_dict(None, user_id, email, fallback_name)


def log_activity(
    access_token: str,
    refresh_token: str,
    user_id: str,
    email: str,
    event_type: str,
    details: str = "",
) -> None:
    if not (access_token and refresh_token and user_id):
        return
    try:
        client = create_supabase_client(access_token, refresh_token)
        client.table("activity_logs").insert(
            {
                "user_id": user_id,
                "user_email": (email or "").lower(),
                "event_type": event_type,
                "details": details[:500],
            }
        ).execute()
    except Exception:
        # Telemetry failure should never break primary app flows
        pass


# ---------------------------------------------------------------------------
# User-Scoped Analysis History (RLS enforces user_id = auth.uid())
# ---------------------------------------------------------------------------
def save_user_analysis(
    access_token: str,
    refresh_token: str,
    user_profile: Dict[str, Any],
    dataset_name: str,
    datasets: Dict[str, pd.DataFrame],
    orig_risk: Dict[str, Any],
    mit_risk: Optional[Dict[str, Any]] = None,
    utility_results: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Persist metadata-only risk analysis summary to Supabase under the logged-in user."""
    if not (access_token and refresh_token and user_profile.get("id")):
        return None
    o_score = float(orig_risk.get("overall_risk_score", 0.0))
    m_score = float(mit_risk.get("overall_risk_score")) if mit_risk else None
    reduction = (
        round(100.0 * (o_score - m_score) / max(o_score, 0.01), 2)
        if (mit_risk is not None and m_score is not None and o_score > 0)
        else (0.0 if mit_risk is not None else None)
    )
    status = "completed" if mit_risk is not None else "baseline_only"
    summary_json = {
        "datasets": list(datasets.keys()),
        "orig_uniqueness_pct": float(orig_risk.get("overall_uniqueness_pct", 0.0)),
        "orig_min_k": int(orig_risk.get("overall_min_k", 0)),
        "mit_uniqueness_pct": float(mit_risk.get("overall_uniqueness_pct", 0.0)) if mit_risk else None,
        "mit_min_k": int(mit_risk.get("overall_min_k", 0)) if mit_risk else None,
    }

    row = {
        "user_id": user_profile["id"],
        "user_name": user_profile.get("full_name", ""),
        "email": user_profile.get("email", "").lower(),
        "dataset_name": (dataset_name or "Unnamed Assessment")[:180],
        "dataset_count": max(len(datasets), 1),
        "total_records": int(orig_risk.get("total_records", 0)),
        "risk_score": round(o_score, 2),
        "risk_classification": str(orig_risk.get("overall_classification", "Unknown")),
        "mitigated_risk_score": round(m_score, 2) if m_score is not None else None,
        "mitigated_classification": str(mit_risk.get("overall_classification")) if mit_risk else None,
        "risk_reduction_pct": reduction,
        "utility_retention_pct": round(float(utility_results.get("overall_utility_retention_pct", 0.0)), 2) if utility_results else None,
        "analysis_status": status,
        "summary_json": summary_json,
    }
    try:
        client = create_supabase_client(access_token, refresh_token)
        resp = client.table("analysis_history").insert(row).execute()
        data = getattr(resp, "data", None) or []
        record_id = str(data[0]["id"]) if data and "id" in data[0] else None
        log_activity(
            access_token,
            refresh_token,
            user_profile["id"],
            user_profile.get("email", ""),
            "analysis_run",
            f"{dataset_name} ({status}, risk={o_score:.2f}" + (f" -> {m_score:.2f}" if m_score is not None else "") + ")",
        )
        return record_id
    except Exception:
        return None


def fetch_user_analyses(access_token: str, refresh_token: str, user_id: str, limit: int = 100) -> pd.DataFrame:
    """Return ONLY the current user's analysis history rows (protected by RLS + explicit filter)."""
    if not (access_token and refresh_token and user_id):
        return pd.DataFrame()
    try:
        client = create_supabase_client(access_token, refresh_token)
        resp = (
            client.table("analysis_history")
            .select("*")
            .eq("user_id", user_id)
            .order("analysis_date", desc=True)
            .limit(int(limit))
            .execute()
        )
        rows = getattr(resp, "data", None) or []
        return pd.DataFrame(rows)
    except Exception:
        return pd.DataFrame()


def delete_user_analysis(access_token: str, refresh_token: str, user_id: str, analysis_id: str) -> bool:
    if not (access_token and refresh_token and user_id and analysis_id):
        return False
    try:
        client = create_supabase_client(access_token, refresh_token)
        client.table("analysis_history").delete().eq("id", analysis_id).eq("user_id", user_id).execute()
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Admin-Only Operations (double-checked in Python AND enforced by Postgres RLS)
# ---------------------------------------------------------------------------
def _require_admin(user_profile: Optional[Dict[str, Any]]) -> None:
    if not user_profile or str(user_profile.get("role", "")).lower() != "admin" or not user_profile.get("is_active", False):
        raise PermissionError("Administrator authorization required.")


def admin_list_users(access_token: str, refresh_token: str, admin_profile: Dict[str, Any]) -> pd.DataFrame:
    _require_admin(admin_profile)
    client = create_supabase_client(access_token, refresh_token)
    resp = client.table("profiles").select("*").order("created_at", desc=True).execute()
    return pd.DataFrame(getattr(resp, "data", None) or [])


def admin_set_user_access(
    access_token: str,
    refresh_token: str,
    admin_profile: Dict[str, Any],
    target_user_id: str,
    is_active: bool,
) -> Tuple[bool, str]:
    _require_admin(admin_profile)
    if target_user_id == admin_profile.get("id") and not is_active:
        return False, "Safety lock: administrators cannot suspend their own active account."
    try:
        client = create_supabase_client(access_token, refresh_token)
        client.table("profiles").update({"is_active": bool(is_active)}).eq("id", target_user_id).execute()
        state_label = "reactivated" if is_active else "suspended"
        log_activity(
            access_token,
            refresh_token,
            admin_profile["id"],
            admin_profile.get("email", ""),
            "access_changed",
            f"Admin {state_label} user {target_user_id}",
        )
        return True, f"User access {state_label} successfully."
    except Exception as exc:
        return False, _friendly_auth_error(exc)


def admin_list_all_analyses(access_token: str, refresh_token: str, admin_profile: Dict[str, Any], limit: int = 250) -> pd.DataFrame:
    _require_admin(admin_profile)
    client = create_supabase_client(access_token, refresh_token)
    resp = client.table("analysis_history").select("*").order("analysis_date", desc=True).limit(int(limit)).execute()
    return pd.DataFrame(getattr(resp, "data", None) or [])


def admin_list_activity_logs(access_token: str, refresh_token: str, admin_profile: Dict[str, Any], limit: int = 200) -> pd.DataFrame:
    _require_admin(admin_profile)
    client = create_supabase_client(access_token, refresh_token)
    resp = client.table("activity_logs").select("*").order("created_at", desc=True).limit(int(limit)).execute()
    return pd.DataFrame(getattr(resp, "data", None) or [])
