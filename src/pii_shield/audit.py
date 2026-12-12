"""Metadata-only privacy audit events. Never store filenames or resume values."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

AUDIT_PATH = Path("data/audit.jsonl")
ACCESS_LOG_PATH = Path("data/access_log.jsonl")


def _append(event, path=None):
    path = path or AUDIT_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event) + "\n")


def write_audit(filename: str, findings, gate: dict, injection_count: int) -> str:
    document_id = str(uuid.uuid4())
    event = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "document_id": document_id,
        "file_type": Path(filename).suffix.lower(),
        "processing_status": "processed",
        "pii_count": len(findings),
        "pii_types": sorted({f.entity_type for f in findings}),
        "gate_passed": bool(gate.get("passed")),
        "residual_count": gate.get("residual_count"),
        "injection_flag_count": injection_count,
    }
    _append(event)
    return document_id


def write_failure_audit(filename: str, stage: str, error_type: str):
    """Record a blocked/failed attempt without filename, content, or exception text."""
    _append({
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "document_id": str(uuid.uuid4()),
        "file_type": Path(filename).suffix.lower(),
        "processing_status": "blocked_or_failed",
        "failure_stage": stage,
        "error_type": error_type,
        "gate_passed": False,
        "pii_count": None,
        "pii_types": [],
        "residual_count": None,
        "injection_flag_count": None,
    })


ACCESS_EVENTS = {"LOGIN_SUCCESS", "LOGIN_FAILED", "LOGOUT", "SESSION_TIMEOUT", "ORIGINAL_VIEWED",
                 "ORIGINAL_VIEW_DENIED", "USER_CREATED", "USER_DISABLED", "USER_ENABLED", "PASSWORD_RESET"}


def write_access_event(action: str, username: str, role: str | None = None, *, document_id: str | None = None,
                       reason: str | None = None, target_user: str | None = None) -> None:
    """Accountability log for staff actions. Records who did what and why, never resume content."""
    if action not in ACCESS_EVENTS:
        raise ValueError(f"Unknown access event: {action}")
    _append({
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "username": (username or "")[:32],
        "role": role or "",
        "document_id": document_id or "",
        "reason": reason or "",
        "target_user": target_user or "",
    }, ACCESS_LOG_PATH)
