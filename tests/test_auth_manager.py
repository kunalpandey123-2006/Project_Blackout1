"""Unit tests for Supabase authentication, RBAC, password recovery, and RLS history helpers."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pandas as pd
import pytest

from modules import auth_manager as am


def _make_fake_client(
    *,
    auth_response=None,
    auth_error: Exception | None = None,
    table_rows: list[dict] | None = None,
):
    client = MagicMock()
    if auth_error is not None:
        client.auth.sign_in_with_password.side_effect = auth_error
        client.auth.sign_up.side_effect = auth_error
        client.auth.reset_password_for_email.side_effect = auth_error
        client.auth.exchange_code_for_session.side_effect = auth_error
        client.auth.update_user.side_effect = auth_error
    elif auth_response is not None:
        client.auth.sign_in_with_password.return_value = auth_response
        client.auth.sign_up.return_value = auth_response
        client.auth.exchange_code_for_session.return_value = auth_response
        client.auth.update_user.return_value = auth_response

    query = MagicMock()
    for method in ("select", "eq", "order", "limit", "insert", "update", "delete"):
        getattr(query, method).return_value = query
    query.execute.return_value = SimpleNamespace(data=table_rows if table_rows is not None else [])
    client.table.return_value = query
    return client, query


def test_input_validation_rules():
    assert am.validate_email("analyst@example.com")[0] is True
    assert am.validate_email("bad-email")[0] is False
    assert am.validate_email("")[0] is False

    assert am.validate_password_strength("StrongPass1")[0] is True
    assert am.validate_password_strength("short1A")[0] is False
    assert am.validate_password_strength("lowercase1")[0] is False
    assert am.validate_password_strength("UPPERCASE1")[0] is False
    assert am.validate_password_strength("NoDigitsHere")[0] is False

    assert am.validate_signup_inputs("Priya Nair", "priya@example.com", "StrongPass1", "StrongPass1")[0] is True
    assert am.validate_signup_inputs("P", "priya@example.com", "StrongPass1", "StrongPass1")[0] is False
    assert am.validate_signup_inputs("Priya Nair", "priya@example.com", "StrongPass1", "Mismatch1")[0] is False


def test_placeholder_credentials_rejected(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://YOUR-PROJECT-REF.supabase.co")
    monkeypatch.setenv("SUPABASE_ANON_KEY", "YOUR-SUPABASE-ANON-OR-PUBLISHABLE-KEY")
    assert am.get_supabase_config() == ("", "", "")
    assert am.is_supabase_configured() is False


def test_signup_never_sends_admin_role_and_handles_confirm_email():
    user_obj = SimpleNamespace(id="u-101", email="new@example.com", identities=[{"id": "i1"}])
    fake_res = SimpleNamespace(user=user_obj, session=None)
    client, _ = _make_fake_client(auth_response=fake_res)

    with (
        patch.object(am, "create_supabase_client", return_value=client),
        patch.object(am, "get_supabase_config", return_value=("https://x.supabase.co", "anon", "https://app.example/")),
    ):
        res = am.sign_up_user("New User", "new@example.com", "SecurePass9", "SecurePass9")

    assert res["ok"] is True
    assert res["needs_email_confirm"] is True
    sent_payload = client.auth.sign_up.call_args.args[0]
    assert "role" not in sent_payload["options"]["data"]
    assert sent_payload["options"]["data"]["full_name"] == "New User"


def test_signup_detects_existing_email_via_empty_identities():
    user_obj = SimpleNamespace(id="u-dup", email="dup@example.com", identities=[])
    fake_res = SimpleNamespace(user=user_obj, session=None)
    client, _ = _make_fake_client(auth_response=fake_res)

    with (
        patch.object(am, "create_supabase_client", return_value=client),
        patch.object(am, "get_supabase_config", return_value=("https://x.supabase.co", "anon", "")),
    ):
        res = am.sign_up_user("Dup User", "dup@example.com", "SecurePass9", "SecurePass9")
    assert res["ok"] is False
    assert "already exists" in res["message"].lower()


def test_login_success_invalid_password_and_suspended_block():
    # 1. Valid login
    user_obj = SimpleNamespace(id="u-1", email="alice@example.com", user_metadata={"full_name": "Alice"})
    sess_obj = SimpleNamespace(access_token="tok-a", refresh_token="tok-r")
    client, _ = _make_fake_client(
        auth_response=SimpleNamespace(user=user_obj, session=sess_obj),
        table_rows=[{"id": "u-1", "full_name": "Alice", "email": "alice@example.com", "role": "user", "is_active": True}],
    )
    with patch.object(am, "create_supabase_client", return_value=client):
        res = am.sign_in_user("alice@example.com", "CorrectPass1")
    assert res["ok"] is True
    assert res["user"]["role"] == "user"
    assert res["access_token"] == "tok-a"

    # 2. Invalid password
    bad_client, _ = _make_fake_client(auth_error=Exception("Invalid login credentials"))
    with patch.object(am, "create_supabase_client", return_value=bad_client):
        bad = am.sign_in_user("alice@example.com", "WrongPass1")
    assert bad["ok"] is False
    assert "invalid email or password" in bad["message"].lower()

    # 3. Suspended user immediately signed out
    susp_client, _ = _make_fake_client(
        auth_response=SimpleNamespace(user=user_obj, session=sess_obj),
        table_rows=[{"id": "u-1", "full_name": "Alice", "email": "alice@example.com", "role": "user", "is_active": False}],
    )
    with patch.object(am, "create_supabase_client", return_value=susp_client):
        susp = am.sign_in_user("alice@example.com", "CorrectPass1")
    assert susp["ok"] is False
    assert "suspended" in susp["message"].lower()
    susp_client.auth.sign_out.assert_called_once()


def test_logout_and_password_recovery_flows():
    client, _ = _make_fake_client(
        auth_response=SimpleNamespace(
            user=SimpleNamespace(id="u-1", email="alice@example.com"),
            session=SimpleNamespace(access_token="at", refresh_token="rt"),
        )
    )
    with (
        patch.object(am, "create_supabase_client", return_value=client),
        patch.object(am, "get_supabase_config", return_value=("https://x.supabase.co", "anon", "https://app.example/")),
    ):
        ok, _ = am.sign_out_user("at", "rt", user_id="u-1", email="alice@example.com")
        assert ok is True
        client.auth.sign_out.assert_called()

        reset = am.request_password_reset("alice@example.com")
        assert reset["ok"] is True
        client.auth.reset_password_for_email.assert_called_once()

        exch = am.exchange_recovery_code("pkce-code-123")
        assert exch["ok"] is True
        assert exch["access_token"] == "at"

        upd = am.update_user_password("at", "rt", "NewSecure9", "NewSecure9")
        assert upd["ok"] is True
        client.auth.update_user.assert_called_once_with({"password": "NewSecure9"})

    bad_upd = am.update_user_password("at", "rt", "weak", "weak")
    assert bad_upd["ok"] is False


def test_user_analysis_history_metadata_only_and_scoped():
    client, query = _make_fake_client(table_rows=[{"id": "h-1", "user_id": "u-1", "dataset_name": "HR_Demo", "risk_score": 68.85}])
    profile = {"id": "u-1", "full_name": "Alice", "email": "alice@example.com", "role": "user", "is_active": True}
    ds = {"HR_Demo": pd.DataFrame({"name": ["SECRET_PERSON"], "age": [30]})}
    orig_risk = {"total_records": 1, "overall_risk_score": 68.85, "overall_classification": "High", "overall_uniqueness_pct": 100.0, "overall_min_k": 1}
    mit_risk = {"overall_risk_score": 18.67, "overall_classification": "Low", "overall_uniqueness_pct": 0.0, "overall_min_k": 5}
    util = {"overall_utility_retention_pct": 98.65}

    with patch.object(am, "create_supabase_client", return_value=client):
        rec_id = am.save_user_analysis("at", "rt", profile, "HR Demo Audit", ds, orig_risk, mit_risk, util)
        assert rec_id == "h-1"
        inserted_row = query.insert.call_args_list[0].args[0]
        assert inserted_row["user_id"] == "u-1"
        assert inserted_row["analysis_status"] == "completed"
        # Guarantee zero raw PII / dataset rows ever leave the server into Supabase
        assert "SECRET_PERSON" not in str(inserted_row)

        df = am.fetch_user_analyses("at", "rt", "u-1")
        assert len(df) == 1
        query.eq.assert_any_call("user_id", "u-1")

        assert am.delete_user_analysis("at", "rt", "u-1", "h-1") is True


def test_admin_authorization_and_self_lockout_guard():
    regular_user = {"id": "u-1", "email": "u1@example.com", "role": "user", "is_active": True}
    suspended_admin = {"id": "a-0", "email": "a0@example.com", "role": "admin", "is_active": False}
    active_admin = {"id": "a-1", "email": "admin@example.com", "role": "admin", "is_active": True}

    with pytest.raises(PermissionError):
        am.admin_list_users("at", "rt", regular_user)
    with pytest.raises(PermissionError):
        am.admin_list_all_analyses("at", "rt", suspended_admin)
    with pytest.raises(PermissionError):
        am.admin_list_activity_logs("at", "rt", regular_user)
    with pytest.raises(PermissionError):
        am.admin_set_user_access("at", "rt", regular_user, "u-2", False)

    # Admin self-suspension blocked
    ok, msg = am.admin_set_user_access("at", "rt", active_admin, "a-1", False)
    assert ok is False
    assert "cannot suspend their own" in msg.lower()

    # Active admin suspending another user succeeds
    client, _ = _make_fake_client(table_rows=[])
    with patch.object(am, "create_supabase_client", return_value=client):
        ok, msg = am.admin_set_user_access("at", "rt", active_admin, "u-2", False)
    assert ok is True
    assert "suspended" in msg.lower()


def test_google_oauth_pkce_start_complete_and_replay_protection():
    fake_storage = {}

    class _FakeStorage:
        def get_item(self, k):
            return fake_storage.get(k)

        def set_item(self, k, v):
            fake_storage[k] = v

    user_obj = SimpleNamespace(id="g-1", email="googleuser@example.com", user_metadata={"full_name": "Google User"})
    sess_obj = SimpleNamespace(access_token="g-at", refresh_token="g-rt")
    client, _ = _make_fake_client(
        auth_response=SimpleNamespace(user=user_obj, session=sess_obj),
        table_rows=[{"id": "g-1", "full_name": "Google User", "email": "googleuser@example.com", "role": "user", "is_active": True}],
    )
    client.auth._storage_key = "sb-test-auth-token"
    client.auth._storage = _FakeStorage()

    def _fake_oauth(creds):
        fake_storage["sb-test-auth-token-code-verifier"] = "secret-verifier-123"
        return SimpleNamespace(url=f"https://example.supabase.co/auth/v1/authorize?provider=google&redirect_to={creds['options']['redirect_to']}")

    client.auth.sign_in_with_oauth.side_effect = _fake_oauth

    with (
        patch.object(am, "create_supabase_client", return_value=client),
        patch.object(am, "get_supabase_config", return_value=("https://example.supabase.co", "anon", "https://projectblackout1.streamlit.app/")),
    ):
        started = am.start_google_oauth()
        assert started["ok"] is True
        assert started["url"].startswith("https://")
        assert "pb_state=" in started["url"]

        # Valid callback exchanges code WITH matching server-side PKCE code_verifier
        done = am.complete_google_oauth("auth-code-999", started["state_id"])
        assert done["ok"] is True
        assert done["user"]["role"] == "user"
        assert done["user"]["email"] == "googleuser@example.com"
        client.auth.exchange_code_for_session.assert_called_once_with(
            {"auth_code": "auth-code-999", "code_verifier": "secret-verifier-123"}
        )

        # Replay with the same state_id MUST fail (one-time-use verifier popped!)
        replay = am.complete_google_oauth("auth-code-999", started["state_id"])
        assert replay["ok"] is False
        assert "expired" in replay["message"].lower()

        # Unknown state_id fails cleanly without exchanging code
        missing = am.complete_google_oauth("auth-code-999", "bogus-state")
        assert missing["ok"] is False
