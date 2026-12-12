import json
from datetime import datetime, timedelta, timezone

import pytest

from pii_shield import auth


@pytest.fixture
def store(tmp_path):
    path = tmp_path / "users.json"
    auth.create_user("officer", "Privacy2026secure", "privacy_officer", path)
    auth.create_user("recruiter1", "Screening2026safe", "recruiter", path)
    return path


def test_passwords_are_hashed_not_stored(store):
    text = store.read_text()
    assert "Privacy2026secure" not in text and "Screening2026safe" not in text
    data = json.loads(text)["officer"]
    assert len(bytes.fromhex(data["salt"])) == 16 and data["iterations"] >= 600_000


def test_correct_password_signs_in_with_role(store):
    assert auth.verify("officer", "Privacy2026secure", store) == (True, "privacy_officer", "Signed in.")
    assert auth.verify("RECRUITER1", "Screening2026safe", store)[1] == "recruiter"


def test_wrong_password_and_unknown_user_give_same_message(store):
    wrong = auth.verify("officer", "nope", store)
    unknown = auth.verify("ghost", "nope", store)
    assert wrong == unknown == (False, None, auth.GENERIC_LOGIN_ERROR)


def test_five_failures_lock_account_even_for_correct_password(store):
    for _ in range(auth.MAX_FAILED):
        auth.verify("recruiter1", "wrong-password-1", store)
    ok, _, message = auth.verify("recruiter1", "Screening2026safe", store)
    assert not ok and "locked" in message


def test_disabled_user_cannot_sign_in(store):
    auth.set_active("recruiter1", False, store)
    assert auth.verify("recruiter1", "Screening2026safe", store)[0] is False


def test_last_privacy_officer_cannot_be_disabled(store):
    with pytest.raises(ValueError):
        auth.set_active("officer", False, store)


@pytest.mark.parametrize("password", ["short1", "nonumbersatallhere", "123456789012345", "officer2026longpw"])
def test_weak_passwords_rejected(tmp_path, password):
    with pytest.raises(ValueError):
        auth.create_user("officer", password, "privacy_officer", tmp_path / "u.json")


def test_reset_password_unlocks(store):
    for _ in range(auth.MAX_FAILED):
        auth.verify("recruiter1", "bad", store)
    auth.reset_password("recruiter1", "NewScreening2027", store)
    assert auth.verify("recruiter1", "NewScreening2027", store)[0] is True


def test_recruiter_cannot_reveal_original_or_open_admin_pages():
    assert not auth.can("recruiter", "reveal_original")
    assert auth.allowed_pages("recruiter") == ["Overview", "Resume workspace"]
    assert auth.can("privacy_officer", "reveal_original")
    assert len(auth.allowed_pages("privacy_officer")) == 5
    assert auth.allowed_pages(None) == []


def test_session_idle_timeout():
    now = datetime.now(timezone.utc)
    assert not auth.session_expired(now - timedelta(minutes=5), now)
    assert auth.session_expired(now - timedelta(minutes=auth.SESSION_IDLE_MINUTES + 1), now)
    assert auth.session_expired(None, now)


def test_access_log_records_reason_but_no_resume_content(tmp_path, monkeypatch):
    from pii_shield import audit
    monkeypatch.setattr(audit, "ACCESS_LOG_PATH", tmp_path / "access.jsonl")
    audit.write_access_event("ORIGINAL_VIEWED", "officer", "privacy_officer",
                             document_id="abc", reason="Check redaction quality")
    event = json.loads((tmp_path / "access.jsonl").read_text())
    assert event["action"] == "ORIGINAL_VIEWED" and event["reason"] == "Check redaction quality"
    assert set(event) == {"timestamp_utc", "action", "username", "role", "document_id", "reason", "target_user"}
    with pytest.raises(ValueError):
        audit.write_access_event("SOMETHING_ELSE", "officer")
