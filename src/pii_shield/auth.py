"""Local authentication and role-based access control (RBAC).

Passwords are never stored. Each account keeps a random salt and a
PBKDF2-HMAC-SHA256 hash (600,000 iterations, OWASP Password Storage Cheat Sheet).
Five wrong passwords lock the account for five minutes.

Roles
-----
recruiter        Screens resumes: sees sanitized text, PII categories, Ollama
                 analysis and protected downloads. Never sees original text.
privacy_officer  Everything a recruiter can do, plus: reveal original text
                 (password re-entry + recorded reason), synthetic data studio,
                 evaluation lab, audit log and user management.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

USERS_PATH = Path("data/users.json")
ITERATIONS = 600_000
MAX_FAILED = 5
LOCK_MINUTES = 5
MIN_PASSWORD_LENGTH = 12
SESSION_IDLE_MINUTES = 15

ROLES = {
    "recruiter": "Recruiter",
    "privacy_officer": "Privacy Officer",
}

PERMISSIONS = {
    "recruiter": {"view_overview", "use_workspace", "view_sanitized", "run_llm", "download_protected"},
    "privacy_officer": {"view_overview", "use_workspace", "view_sanitized", "run_llm", "download_protected",
                        "reveal_original", "use_synthetic_studio", "use_evaluation", "view_audit",
                        "manage_users"},
}

PAGE_PERMISSION = {
    "Overview": "view_overview",
    "Synthetic resume studio": "use_synthetic_studio",
    "Resume workspace": "use_workspace",
    "Evaluation lab": "use_evaluation",
    "Audit & privacy": "view_audit",
}

USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,32}$")
GENERIC_LOGIN_ERROR = "Incorrect username or password."
_DUMMY_SALT = bytes(16)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _hash(password: str, salt: bytes, iterations: int = ITERATIONS) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def _load(path: Path | None = None) -> dict:
    path = path or USERS_PATH
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _save(users: dict, path: Path | None = None) -> None:
    path = path or USERS_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(users, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def can(role: str | None, permission: str) -> bool:
    return permission in PERMISSIONS.get(role or "", set())


def allowed_pages(role: str | None) -> list[str]:
    return [page for page, perm in PAGE_PERMISSION.items() if can(role, perm)]


def users_exist(path: Path | None = None) -> bool:
    return bool(_load(path))


def password_problems(password: str, username: str = "") -> list[str]:
    problems = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"at least {MIN_PASSWORD_LENGTH} characters")
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        problems.append("at least one letter and one number")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    return problems


def create_user(username: str, password: str, role: str, path: Path | None = None) -> None:
    username = username.strip().lower()
    if not USERNAME_RE.match(username):
        raise ValueError("Username must be 3–32 characters: lowercase letters, numbers, dot, dash or underscore.")
    if role not in ROLES:
        raise ValueError("Unknown role.")
    problems = password_problems(password, username)
    if problems:
        raise ValueError("Password needs " + "; ".join(problems) + ".")
    users = _load(path)
    if username in users:
        raise ValueError("That username already exists.")
    salt = secrets.token_bytes(16)
    users[username] = {
        "role": role,
        "salt": salt.hex(),
        "hash": _hash(password, salt).hex(),
        "iterations": ITERATIONS,
        "active": True,
        "failed_attempts": 0,
        "locked_until": None,
        "created_utc": _now().isoformat(),
    }
    _save(users, path)


def reset_password(username: str, new_password: str, path: Path | None = None) -> None:
    users = _load(path)
    user = users.get(username)
    if not user:
        raise ValueError("Unknown user.")
    problems = password_problems(new_password, username)
    if problems:
        raise ValueError("Password needs " + "; ".join(problems) + ".")
    salt = secrets.token_bytes(16)
    user.update(salt=salt.hex(), hash=_hash(new_password, salt).hex(), iterations=ITERATIONS,
                failed_attempts=0, locked_until=None)
    _save(users, path)


def set_active(username: str, active: bool, path: Path | None = None) -> None:
    users = _load(path)
    if username not in users:
        raise ValueError("Unknown user.")
    if not active and users[username]["role"] == "privacy_officer":
        officers = [u for u, d in users.items() if d["role"] == "privacy_officer" and d["active"]]
        if officers == [username]:
            raise ValueError("Cannot disable the last active Privacy Officer.")
    users[username]["active"] = active
    if active:
        users[username].update(failed_attempts=0, locked_until=None)
    _save(users, path)


def list_users(path: Path | None = None) -> list[dict]:
    rows = []
    for name, data in sorted(_load(path).items()):
        rows.append({"username": name, "role": ROLES[data["role"]], "active": data["active"],
                     "failed_attempts": data["failed_attempts"],
                     "locked_until_utc": data["locked_until"] or ""})
    return rows


def verify(username: str, password: str, path: Path | None = None) -> tuple[bool, str | None, str]:
    """Return (ok, role, message). Unknown users and wrong passwords get the same message."""
    username = (username or "").strip().lower()
    users = _load(path)
    user = users.get(username)
    if not user:
        _hash(password or "", _DUMMY_SALT)  # same work as a real check: no timing hint that the user is unknown
        return False, None, GENERIC_LOGIN_ERROR
    if not user["active"]:
        _hash(password or "", _DUMMY_SALT)
        return False, None, GENERIC_LOGIN_ERROR
    if user["locked_until"] and datetime.fromisoformat(user["locked_until"]) > _now():
        return False, None, f"Account temporarily locked after {MAX_FAILED} failed attempts. Try again later."
    candidate = _hash(password or "", bytes.fromhex(user["salt"]), user.get("iterations", ITERATIONS))
    if hmac.compare_digest(candidate.hex(), user["hash"]):
        user.update(failed_attempts=0, locked_until=None, last_login_utc=_now().isoformat())
        _save(users, path)
        return True, user["role"], "Signed in."
    user["failed_attempts"] += 1
    if user["failed_attempts"] >= MAX_FAILED:
        user["locked_until"] = (_now() + timedelta(minutes=LOCK_MINUTES)).isoformat()
        user["failed_attempts"] = 0
    _save(users, path)
    return False, None, GENERIC_LOGIN_ERROR


def session_expired(last_activity: datetime | None, now: datetime | None = None) -> bool:
    if last_activity is None:
        return True
    return (now or _now()) - last_activity > timedelta(minutes=SESSION_IDLE_MINUTES)
