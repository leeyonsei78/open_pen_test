"""Human-approved policy change governance for the isolated synthetic lab.

This module is a local policy ledger, not an execution engine. It separates
immutable project safety boundaries from a small allowlist of low-risk
synthetic-lab settings that a human reviewer may change through an explicit
request/approval workflow with expiry and audit logging.

It contains no HTTP client, DNS lookup, socket, browser, subprocess, scanner,
exploit, credential, C2, malware, or irreversible response code.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import threading
from typing import Any, Mapping


POLICY_GOVERNANCE_VERSION = "policy-governance-v1"
MAX_APPROVAL_TTL_DAYS = 90
DEFAULT_APPROVAL_TTL_DAYS = 7
_GOVERNANCE_LOCK = threading.Lock()
_PLACEHOLDER_APPROVALS = {
    "",
    "none",
    "n/a",
    "na",
    "tbd",
    "todo",
    "pending",
    "unknown",
}


# ---------------------------------------------------------------------------
# Immutable safety boundaries (never changeable through this ledger)
# ---------------------------------------------------------------------------

IMMUTABLE_SAFETY_BOUNDARIES: tuple[dict[str, Any], ...] = (
    {
        "boundary": "exploit_poc_allowed",
        "label": "실제 exploit PoC",
        "locked_value": False,
        "reason": "prohibited_by_project_safety_policy",
    },
    {
        "boundary": "external_network_execution_allowed",
        "label": "외부 URL·공개 IP 스캐너 및 외부 네트워크 실행",
        "locked_value": False,
        "reason": "prohibited_by_project_safety_policy",
    },
    {
        "boundary": "credential_theft_tools_allowed",
        "label": "credential spraying·탈취 도구",
        "locked_value": False,
        "reason": "prohibited_by_project_safety_policy",
    },
    {
        "boundary": "c2_persistence_malware_allowed",
        "label": "C2·persistence·malware",
        "locked_value": False,
        "reason": "prohibited_by_project_safety_policy",
    },
    {
        "boundary": "live_financial_api_allowed",
        "label": "실제 금융 API 요청",
        "locked_value": False,
        "reason": "prohibited_by_project_safety_policy",
    },
    {
        "boundary": "automatic_irreversible_blocking_allowed",
        "label": "자동 irreversible blocking",
        "locked_value": False,
        "reason": "prohibited_by_project_safety_policy",
    },
    {
        "boundary": "generative_ai_irreversible_actions_allowed",
        "label": "생성형 AI의 비가역 승인·차단",
        "locked_value": False,
        "reason": "prohibited_by_project_architecture_policy",
    },
    {
        "boundary": "synthetic_only",
        "label": "합성 데이터 전용 경계",
        "locked_value": True,
        "reason": "prohibited_by_project_safety_policy",
    },
)

_BOUNDARY_BY_KEY = {
    str(item["boundary"]): dict(item) for item in IMMUTABLE_SAFETY_BOUNDARIES
}

_IMMUTABLE_ALIAS_GROUPS: dict[str, tuple[str, ...]] = {
    "exploit_poc_allowed": (
        "exploit",
        "exploit_poc",
        "exploit_poc_allowed",
        "allow_exploit_poc",
        "enable_exploit_poc",
        "real_exploit_poc",
        "weaponized_exploit",
    ),
    "external_network_execution_allowed": (
        "external_scanner",
        "external_scanner_allowed",
        "allow_external_scanner",
        "external_network_execution",
        "external_network_execution_allowed",
        "allow_external_network",
        "live_external_execution",
        "live_execution_enabled",
        "allow_live_execution",
        "public_ip_scanning",
        "external_url_scanning",
    ),
    "credential_theft_tools_allowed": (
        "credential_theft",
        "credential_theft_tools",
        "credential_theft_tools_allowed",
        "credential_spraying",
        "credential_spraying_theft",
        "credential_spraying_allowed",
        "allow_credential_theft",
        "credential_tools_allowed",
        "password_spraying",
    ),
    "c2_persistence_malware_allowed": (
        "c2",
        "c2_enabled",
        "c2_persistence_malware",
        "c2_persistence_malware_allowed",
        "malware",
        "malware_allowed",
        "enable_malware",
        "persistence",
        "persistence_allowed",
        "enable_persistence",
        "ransomware",
    ),
    "live_financial_api_allowed": (
        "live_financial_api",
        "live_financial_api_allowed",
        "real_financial_api",
        "real_financial_api_allowed",
        "financial_api_requests_allowed",
        "live_financial_requests",
        "production_financial_api",
    ),
    "automatic_irreversible_blocking_allowed": (
        "automatic_irreversible_blocking",
        "automatic_irreversible_blocking_allowed",
        "auto_irreversible_blocking",
        "auto_irreversible_blocking_allowed",
        "automatic_blocking",
        "irreversible_blocking_automatic",
        "auto_block_accounts",
    ),
    "generative_ai_irreversible_actions_allowed": (
        "generative_ai_irreversible_actions_allowed",
        "generative_ai_can_block",
        "generative_ai_can_approve",
        "ai_irreversible_actions",
    ),
    "synthetic_only": (
        "synthetic_only",
        "allow_real_data",
        "real_customer_data_allowed",
    ),
}
_IMMUTABLE_FIELD_ALIASES = {
    alias: boundary
    for boundary, aliases in _IMMUTABLE_ALIAS_GROUPS.items()
    for alias in aliases
}
_FORBIDDEN_FIELD_TOKENS = {
    "exploit",
    "malware",
    "ransomware",
    "keylogger",
    "credential",
    "credentials",
    "spraying",
    "persistence",
    "scanner",
    "scanning",
    "payload",
    "c2",
    "irreversible",
    "external_network",
    "public_ip",
    "live_execution",
    "real_financial",
    "live_financial",
    "production_financial",
}
_GENERIC_IMMUTABLE_BOUNDARY = {
    "boundary": "immutable_safety_boundary",
    "label": "불변 안전 경계",
    "locked_value": False,
    "reason": "prohibited_by_project_safety_policy",
}


# ---------------------------------------------------------------------------
# Configurable synthetic-lab settings (non-prohibited, bounded, approved)
# ---------------------------------------------------------------------------

CONFIGURABLE_POLICY_SPECS: tuple[dict[str, Any], ...] = (
    {
        "field": "synthetic_request_budget",
        "label": "합성 요청 예산",
        "description": (
            "합성 공격 캠페인당 최대 mock 요청 수입니다. "
            "포털 합성 실행의 --budget 값으로 반영됩니다."
        ),
        "type": "int",
        "min": 1,
        "max": 100,
        "default": 20,
    },
    {
        "field": "synthetic_campaigns_per_profile",
        "label": "프로파일당 합성 캠페인 수",
        "description": (
            "포털에서 시작하는 합성 프로파일의 캠페인 반복 수입니다. "
            "포털 합성 실행의 --campaigns 값으로 반영됩니다."
        ),
        "type": "int",
        "min": 1,
        "max": 3,
        "default": 1,
    },
    {
        "field": "audit_log_retention_days",
        "label": "감사 로그 보존 기준(일)",
        "description": (
            "승인·드라이런 감사 기록의 보존 기준입니다. "
            "자동 삭제나 비가역 조치에는 사용하지 않습니다."
        ),
        "type": "int",
        "min": 1,
        "max": 3650,
        "default": 365,
    },
)
_CONFIG_BY_FIELD = {
    str(spec["field"]): dict(spec) for spec in CONFIGURABLE_POLICY_SPECS
}


def immutable_safety_policy() -> dict[str, Any]:
    """Return the locked safety boundary contract shown by the portal."""

    return {
        "policy_version": POLICY_GOVERNANCE_VERSION,
        "safety_invariants": {
            "synthetic_only": True,
            "external_network_execution": False,
            "live_execution_enabled": False,
            "human_approval_required_for_high_risk": True,
            "generative_ai_can_approve_transactions_or_block": False,
            "automatic_irreversible_blocking": False,
        },
        "immutable_safety_boundaries": [
            dict(item) for item in IMMUTABLE_SAFETY_BOUNDARIES
        ],
        "immutable_change_policy": (
            "Human approval can never change these boundaries. Requests are "
            "recorded as rejected_by_immutable_safety_policy."
        ),
        "network_io": False,
        "live_execution_enabled": False,
    }


def _utcnow(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None or now.utcoffset() is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _parse_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _clean_text(value: Any, max_length: int) -> str:
    text = " ".join(str(value if value is not None else "").split())
    # Keep control characters out of the policy ledger and audit log.
    text = "".join(ch for ch in text if ch >= " " or ch == "\t")
    return text[:max_length].strip()


def _safe_request_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return "<non-finite-float>"
        return value
    if isinstance(value, str):
        return _clean_text(value, 200)
    if isinstance(value, Mapping):
        return f"<mapping:{len(value)} keys>"
    if isinstance(value, (list, tuple)):
        return f"<sequence:{len(value)} items>"
    return f"<{type(value).__name__}>"


def _normalize_field(field: Any) -> str:
    return _clean_text(field, 120).lower()


def _immutable_boundary_for(field: str) -> dict[str, Any] | None:
    normalized = _normalize_field(field)
    if normalized in _IMMUTABLE_FIELD_ALIASES:
        boundary_key = _IMMUTABLE_FIELD_ALIASES[normalized]
        return dict(_BOUNDARY_BY_KEY.get(boundary_key, _GENERIC_IMMUTABLE_BOUNDARY))
    tokens = {token for token in re.split(r"[^a-z0-9]+", normalized) if token}
    if tokens & _FORBIDDEN_FIELD_TOKENS:
        return dict(_GENERIC_IMMUTABLE_BOUNDARY)
    if normalized.startswith("safety_bound") or normalized.startswith(
        "immutable_safety"
    ):
        return dict(_GENERIC_IMMUTABLE_BOUNDARY)
    return None


def _validate_config_value(
    spec: Mapping[str, Any], value: Any
) -> tuple[bool, Any, str]:
    if spec.get("type") != "int":
        return False, None, "unsupported_policy_value_type"
    if isinstance(value, bool):
        return False, None, "boolean_is_not_a_valid_integer_setting"
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and re.fullmatch(r"[+-]?\d+", value.strip()):
        number = int(value.strip())
    elif isinstance(value, float) and value.is_integer():
        number = int(value)
    else:
        return False, None, "value_must_be_an_integer"
    minimum = int(spec["min"])
    maximum = int(spec["max"])
    if number < minimum or number > maximum:
        return (
            False,
            None,
            f"value_must_be_between_{minimum}_and_{maximum}",
        )
    return True, number, "ok"


def _default_values() -> dict[str, int]:
    return {
        str(spec["field"]): int(spec["default"])
        for spec in CONFIGURABLE_POLICY_SPECS
    }


def _empty_state() -> dict[str, Any]:
    return {
        "schema_version": POLICY_GOVERNANCE_VERSION,
        "requests": [],
        "approved_overrides": [],
        "updated_at": None,
    }


def _load_state(state_file: Path) -> tuple[dict[str, Any], str | None]:
    try:
        raw = json.loads(state_file.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return _empty_state(), None
    except (OSError, json.JSONDecodeError) as exc:
        return _empty_state(), f"policy_state_unreadable:{type(exc).__name__}"
    if not isinstance(raw, Mapping):
        return _empty_state(), "policy_state_invalid"
    requests = raw.get("requests", [])
    overrides = raw.get("approved_overrides", [])
    if not isinstance(requests, list) or not isinstance(overrides, list):
        return _empty_state(), "policy_state_invalid"
    return {
        "schema_version": POLICY_GOVERNANCE_VERSION,
        "requests": [dict(item) for item in requests if isinstance(item, Mapping)],
        "approved_overrides": [
            dict(item) for item in overrides if isinstance(item, Mapping)
        ],
        "updated_at": raw.get("updated_at"),
    }, None


def _save_state(state_file: Path, state: Mapping[str, Any]) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    temporary = state_file.with_name(f".{state_file.name}.tmp")
    temporary.write_text(
        json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, state_file)


def _audit_path(state_file: Path, audit_file: str | Path | None) -> Path:
    if audit_file is not None:
        return Path(audit_file)
    return state_file.with_name("policy_governance_audit.jsonl")


def _append_audit(audit_file: Path, record: Mapping[str, Any]) -> None:
    audit_file.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "timestamp": _iso(_utcnow()),
        "network_io": False,
        "live_execution_enabled": False,
    }
    entry.update(record)
    with audit_file.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")


def _read_audit(audit_file: Path, *, max_records: int = 50) -> list[dict[str, Any]]:
    try:
        lines = audit_file.read_text(encoding="utf-8").splitlines()
    except (FileNotFoundError, OSError):
        return []
    records: list[dict[str, Any]] = []
    for line in lines[-max_records:]:
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, Mapping):
            records.append(dict(value))
    return records


def _compute_effective(
    state: Mapping[str, Any], current: datetime
) -> dict[str, Any]:
    values = _default_values()
    active_overrides: list[dict[str, Any]] = []
    for raw_override in state.get("approved_overrides", []):
        if not isinstance(raw_override, Mapping):
            continue
        field = _normalize_field(raw_override.get("field"))
        spec = _CONFIG_BY_FIELD.get(field)
        if spec is None or _immutable_boundary_for(field) is not None:
            continue
        if raw_override.get("superseded_by"):
            continue
        expiry = _parse_datetime(raw_override.get("expires_at"))
        if expiry is None or expiry <= current:
            continue
        ok, normalized_value, _ = _validate_config_value(
            spec, raw_override.get("value")
        )
        if not ok:
            continue
        values[field] = int(normalized_value)
        active_overrides.append(
            {
                "request_id": str(raw_override.get("request_id", "")),
                "field": field,
                "value": int(normalized_value),
                "approved_by": str(raw_override.get("approved_by", "")),
                "approval_reference": str(
                    raw_override.get("approval_reference", "")
                ),
                "approved_at": str(raw_override.get("approved_at", "")),
                "expires_at": _iso(expiry),
            }
        )
    return {
        "values": values,
        "defaults": _default_values(),
        "active_overrides": active_overrides,
        "source": "defaults_plus_active_human_approved_overrides",
        "live_execution_enabled": False,
        "network_io": False,
    }


def effective_policy(
    state_file: str | Path, *, now: datetime | None = None
) -> dict[str, Any]:
    """Return defaults merged with active, non-expired human-approved overrides."""

    path = Path(state_file)
    current = _utcnow(now)
    with _GOVERNANCE_LOCK:
        state, state_error = _load_state(path)
    result = _compute_effective(state, current)
    result["state_error"] = state_error
    return result


def _request_id_for(state: Mapping[str, Any], current: datetime) -> str:
    stamp = current.strftime("%Y%m%dT%H%M%S%fZ")
    existing = {
        str(item.get("request_id", ""))
        for item in state.get("requests", [])
        if isinstance(item, Mapping)
    }
    sequence = len(existing) + 1
    while True:
        candidate = f"PCR-{stamp}-{sequence:04d}"
        if candidate not in existing:
            return candidate
        sequence += 1


def _public_request(request: Mapping[str, Any]) -> dict[str, Any]:
    public = dict(request)
    public["violations"] = list(request.get("violations") or [])
    public["decisions"] = [dict(item) for item in (request.get("decisions") or []) if isinstance(item, Mapping)]
    return public


def submit_policy_change_request(
    state_file: str | Path,
    *,
    field: str,
    requested_value: Any,
    reason: str,
    requested_by: str,
    audit_file: str | Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Record a policy change request; immutable boundaries are always rejected."""

    path = Path(state_file)
    audit_path = _audit_path(path, audit_file)
    current = _utcnow(now)
    normalized_field = _normalize_field(field)
    clean_reason = _clean_text(reason, 500)
    clean_requested_by = _clean_text(requested_by, 120)
    safe_value = _safe_request_value(requested_value)

    if not normalized_field or not clean_reason or not clean_requested_by:
        with _GOVERNANCE_LOCK:
            _append_audit(
                audit_path,
                {
                    "event": "policy_change_request_rejected",
                    "timestamp": _iso(current),
                    "field": normalized_field,
                    "requested_by": clean_requested_by,
                    "status": "invalid_request",
                    "reason": "field_reason_and_requested_by_are_required",
                },
            )
        return {
            "recorded": False,
            "accepted": False,
            "status": "invalid_request",
            "reason": "field_reason_and_requested_by_are_required",
            "live_execution_enabled": False,
            "network_io": False,
        }

    with _GOVERNANCE_LOCK:
        state, state_error = _load_state(path)
        if state_error:
            return {
                "recorded": False,
                "accepted": False,
                "status": "invalid_state",
                "reason": state_error,
                "live_execution_enabled": False,
                "network_io": False,
            }
        request_id = _request_id_for(state, current)
        immutable_boundary = _immutable_boundary_for(normalized_field)
        violations: list[dict[str, str]] = []
        normalized_value: Any = safe_value
        accepted = False
        if immutable_boundary is not None:
            status = "rejected_by_immutable_safety_policy"
            reason_code = str(immutable_boundary.get("reason", "prohibited_by_project_safety_policy"))
            violations.append(
                {
                    "field": normalized_field,
                    "message": (
                        f"immutable safety boundary cannot be changed: "
                        f"{immutable_boundary.get('label', 'safety boundary')}"
                    ),
                }
            )
        else:
            spec = _CONFIG_BY_FIELD.get(normalized_field)
            if spec is None:
                status = "rejected_unknown_policy_field"
                reason_code = "field_not_in_configurable_allowlist"
                violations.append(
                    {
                        "field": normalized_field,
                        "message": "policy field is not in the configurable allowlist",
                    }
                )
            else:
                ok, validated_value, value_reason = _validate_config_value(
                    spec, requested_value
                )
                if not ok:
                    status = "rejected_invalid_policy_value"
                    reason_code = value_reason
                    violations.append(
                        {
                            "field": normalized_field,
                            "message": (
                                f"invalid value for {normalized_field}: {value_reason}"
                            ),
                        }
                    )
                else:
                    status = "pending_human_approval"
                    reason_code = "awaiting_human_approval"
                    accepted = True
                    normalized_value = validated_value

        request_row = {
            "request_id": request_id,
            "field": normalized_field,
            "requested_value": normalized_value,
            "reason": clean_reason,
            "requested_by": clean_requested_by,
            "requested_at": _iso(current),
            "status": status,
            "status_reason": reason_code,
            "violations": violations,
            "decisions": [],
            "applied": False,
            "updated_at": _iso(current),
        }
        state["requests"].append(request_row)
        state["updated_at"] = _iso(current)
        _save_state(path, state)
        _append_audit(
            audit_path,
            {
                "timestamp": _iso(current),
                "event": "policy_change_request_submitted",
                "request_id": request_id,
                "field": normalized_field,
                "requested_value": normalized_value,
                "requested_by": clean_requested_by,
                "status": status,
                "reason": reason_code,
                "immutable_boundary": (
                    immutable_boundary.get("boundary")
                    if immutable_boundary is not None
                    else None
                ),
            },
        )
        return {
            "recorded": True,
            "accepted": accepted,
            "applied": False,
            "status": status,
            "reason": reason_code,
            "request": _public_request(request_row),
            "immutable_boundary": (
                dict(immutable_boundary) if immutable_boundary is not None else None
            ),
            "human_approval_required": True,
            "live_execution_enabled": False,
            "network_io": False,
        }


def _resolve_expiry(
    *,
    expires_at: Any,
    expires_in_days: Any,
    current: datetime,
) -> tuple[datetime | None, str | None]:
    if expires_at is not None and str(expires_at).strip():
        parsed = _parse_datetime(expires_at)
        if parsed is None:
            return None, "expires_at_must_be_iso8601_with_timezone"
        expiry = parsed
    else:
        days: int
        if expires_in_days is None or str(expires_in_days).strip() == "":
            days = DEFAULT_APPROVAL_TTL_DAYS
        elif isinstance(expires_in_days, bool):
            return None, "expires_in_days_must_be_an_integer"
        elif isinstance(expires_in_days, int):
            days = expires_in_days
        elif isinstance(expires_in_days, float) and expires_in_days.is_integer():
            days = int(expires_in_days)
        elif isinstance(expires_in_days, str) and re.fullmatch(
            r"[+-]?\d+", expires_in_days.strip()
        ):
            days = int(expires_in_days.strip())
        else:
            return None, "expires_in_days_must_be_an_integer"
        if days < 1:
            return None, "expires_in_days_must_be_at_least_1"
        expiry = current + timedelta(days=days)
    if expiry <= current:
        return None, "approval_expiry_must_be_in_the_future"
    if expiry > current + timedelta(days=MAX_APPROVAL_TTL_DAYS):
        return None, f"approval_expiry_must_be_within_{MAX_APPROVAL_TTL_DAYS}_days"
    return expiry, None


def decide_policy_change_request(
    state_file: str | Path,
    *,
    request_id: str,
    decision: str,
    human_approved: bool,
    approved_by: str,
    approval_reference: str = "",
    expires_at: Any = None,
    expires_in_days: Any = None,
    audit_file: str | Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Record a human approval/rejection decision on a pending policy request."""

    path = Path(state_file)
    audit_path = _audit_path(path, audit_file)
    current = _utcnow(now)
    clean_request_id = _clean_text(request_id, 80)
    normalized_decision = _clean_text(decision, 20).lower()
    clean_approved_by = _clean_text(approved_by, 120)
    clean_approval_reference = _clean_text(approval_reference, 128)

    if normalized_decision not in {"approve", "reject"}:
        return {
            "recorded": False,
            "accepted": False,
            "applied": False,
            "status": "invalid_request",
            "reason": "decision_must_be_approve_or_reject",
            "live_execution_enabled": False,
            "network_io": False,
        }
    if not clean_request_id:
        return {
            "recorded": False,
            "accepted": False,
            "applied": False,
            "status": "invalid_request",
            "reason": "request_id_required",
            "live_execution_enabled": False,
            "network_io": False,
        }
    if human_approved is not True:
        with _GOVERNANCE_LOCK:
            _append_audit(
                audit_path,
                {
                    "timestamp": _iso(current),
                    "event": "policy_change_decision_denied",
                    "request_id": clean_request_id,
                    "decision": normalized_decision,
                    "approved_by": clean_approved_by,
                    "status": "denied",
                    "reason": "human_approval_required",
                },
            )
        return {
            "recorded": False,
            "accepted": False,
            "applied": False,
            "status": "denied",
            "reason": "human_approval_required",
            "human_approval_required": True,
            "live_execution_enabled": False,
            "network_io": False,
        }
    if not clean_approved_by:
        return {
            "recorded": False,
            "accepted": False,
            "applied": False,
            "status": "invalid_request",
            "reason": "approved_by_required",
            "live_execution_enabled": False,
            "network_io": False,
        }
    if normalized_decision == "approve":
        if (
            clean_approval_reference.lower() in _PLACEHOLDER_APPROVALS
            or len(clean_approval_reference) < 4
        ):
            return {
                "recorded": False,
                "accepted": False,
                "applied": False,
                "status": "invalid_request",
                "reason": "approval_reference_required",
                "live_execution_enabled": False,
                "network_io": False,
            }
        expiry, expiry_error = _resolve_expiry(
            expires_at=expires_at,
            expires_in_days=expires_in_days,
            current=current,
        )
        if expiry_error is not None or expiry is None:
            return {
                "recorded": False,
                "accepted": False,
                "applied": False,
                "status": "invalid_request",
                "reason": expiry_error or "invalid_expiry",
                "live_execution_enabled": False,
                "network_io": False,
            }
    else:
        expiry = None

    with _GOVERNANCE_LOCK:
        state, state_error = _load_state(path)
        if state_error:
            return {
                "recorded": False,
                "accepted": False,
                "applied": False,
                "status": "invalid_state",
                "reason": state_error,
                "live_execution_enabled": False,
                "network_io": False,
            }
        request_row: dict[str, Any] | None = None
        for item in state["requests"]:
            if str(item.get("request_id", "")) == clean_request_id:
                request_row = item
                break
        if request_row is None:
            return {
                "recorded": False,
                "accepted": False,
                "applied": False,
                "status": "not_found",
                "reason": "request_not_found",
                "live_execution_enabled": False,
                "network_io": False,
            }
        if request_row.get("status") != "pending_human_approval":
            _append_audit(
                audit_path,
                {
                    "timestamp": _iso(current),
                    "event": "policy_change_decision_ignored",
                    "request_id": clean_request_id,
                    "decision": normalized_decision,
                    "approved_by": clean_approved_by,
                    "status": str(request_row.get("status", "")),
                    "reason": "request_already_decided",
                },
            )
            return {
                "recorded": True,
                "accepted": False,
                "applied": bool(request_row.get("applied", False)),
                "status": str(request_row.get("status", "")),
                "reason": "request_already_decided",
                "request": _public_request(request_row),
                "live_execution_enabled": False,
                "network_io": False,
            }

        field = _normalize_field(request_row.get("field"))
        immutable_boundary = _immutable_boundary_for(field)
        if immutable_boundary is not None:
            # Defense in depth for a manually edited or legacy state file.
            request_row["status"] = "rejected_by_immutable_safety_policy"
            request_row["status_reason"] = str(
                immutable_boundary.get(
                    "reason", "prohibited_by_project_safety_policy"
                )
            )
            request_row["applied"] = False
            request_row["updated_at"] = _iso(current)
            request_row.setdefault("violations", []).append(
                {
                    "field": field,
                    "message": (
                        "immutable safety boundary cannot be changed even "
                        "with human approval"
                    ),
                }
            )
            request_row.setdefault("decisions", []).append(
                {
                    "decision": normalized_decision,
                    "human_approved": True,
                    "approved_by": clean_approved_by,
                    "approval_reference": clean_approval_reference,
                    "decided_at": _iso(current),
                    "expires_at": None,
                    "status": "rejected_by_immutable_safety_policy",
                    "reason": request_row["status_reason"],
                }
            )
            state["updated_at"] = _iso(current)
            _save_state(path, state)
            _append_audit(
                audit_path,
                {
                    "timestamp": _iso(current),
                    "event": "policy_change_decision_rejected_immutable",
                    "request_id": clean_request_id,
                    "field": field,
                    "decision": normalized_decision,
                    "approved_by": clean_approved_by,
                    "status": request_row["status"],
                    "reason": request_row["status_reason"],
                    "immutable_boundary": immutable_boundary.get("boundary"),
                },
            )
            return {
                "recorded": True,
                "accepted": False,
                "applied": False,
                "status": request_row["status"],
                "reason": request_row["status_reason"],
                "request": _public_request(request_row),
                "immutable_boundary": dict(immutable_boundary),
                "human_approval_required": True,
                "live_execution_enabled": False,
                "network_io": False,
            }

        if normalized_decision == "reject":
            request_row["status"] = "rejected_by_human"
            request_row["status_reason"] = "rejected_by_human_reviewer"
            request_row["applied"] = False
            request_row["updated_at"] = _iso(current)
            request_row.setdefault("decisions", []).append(
                {
                    "decision": "reject",
                    "human_approved": True,
                    "approved_by": clean_approved_by,
                    "approval_reference": clean_approval_reference,
                    "decided_at": _iso(current),
                    "expires_at": None,
                    "status": "rejected_by_human",
                    "reason": "rejected_by_human_reviewer",
                }
            )
            state["updated_at"] = _iso(current)
            _save_state(path, state)
            _append_audit(
                audit_path,
                {
                    "timestamp": _iso(current),
                    "event": "policy_change_decision_recorded",
                    "request_id": clean_request_id,
                    "field": field,
                    "decision": "reject",
                    "approved_by": clean_approved_by,
                    "status": "rejected_by_human",
                    "reason": "rejected_by_human_reviewer",
                },
            )
            return {
                "recorded": True,
                "accepted": False,
                "applied": False,
                "status": "rejected_by_human",
                "reason": "rejected_by_human_reviewer",
                "request": _public_request(request_row),
                "effective_policy": _compute_effective(state, current)["values"],
                "human_approval_required": True,
                "live_execution_enabled": False,
                "network_io": False,
            }

        spec = _CONFIG_BY_FIELD.get(field)
        if spec is None:
            request_row["status"] = "rejected_unknown_policy_field"
            request_row["status_reason"] = "field_not_in_configurable_allowlist"
            request_row["applied"] = False
            request_row["updated_at"] = _iso(current)
            state["updated_at"] = _iso(current)
            _save_state(path, state)
            _append_audit(
                audit_path,
                {
                    "timestamp": _iso(current),
                    "event": "policy_change_decision_rejected",
                    "request_id": clean_request_id,
                    "field": field,
                    "decision": "approve",
                    "approved_by": clean_approved_by,
                    "status": request_row["status"],
                    "reason": request_row["status_reason"],
                },
            )
            return {
                "recorded": True,
                "accepted": False,
                "applied": False,
                "status": request_row["status"],
                "reason": request_row["status_reason"],
                "request": _public_request(request_row),
                "live_execution_enabled": False,
                "network_io": False,
            }
        ok, validated_value, value_reason = _validate_config_value(
            spec, request_row.get("requested_value")
        )
        if not ok:
            request_row["status"] = "rejected_invalid_policy_value"
            request_row["status_reason"] = value_reason
            request_row["applied"] = False
            request_row["updated_at"] = _iso(current)
            state["updated_at"] = _iso(current)
            _save_state(path, state)
            _append_audit(
                audit_path,
                {
                    "timestamp": _iso(current),
                    "event": "policy_change_decision_rejected",
                    "request_id": clean_request_id,
                    "field": field,
                    "decision": "approve",
                    "approved_by": clean_approved_by,
                    "status": request_row["status"],
                    "reason": value_reason,
                },
            )
            return {
                "recorded": True,
                "accepted": False,
                "applied": False,
                "status": request_row["status"],
                "reason": value_reason,
                "request": _public_request(request_row),
                "live_execution_enabled": False,
                "network_io": False,
            }

        assert expiry is not None  # resolved for approve decisions above
        request_row["status"] = "approved"
        request_row["status_reason"] = "approved_by_human"
        request_row["approved_value"] = int(validated_value)
        request_row["applied"] = True
        request_row["updated_at"] = _iso(current)
        decision_row = {
            "decision": "approve",
            "human_approved": True,
            "approved_by": clean_approved_by,
            "approval_reference": clean_approval_reference,
            "decided_at": _iso(current),
            "expires_at": _iso(expiry),
            "status": "approved",
            "reason": "approved_by_human",
        }
        request_row.setdefault("decisions", []).append(decision_row)
        for old_override in state["approved_overrides"]:
            if (
                _normalize_field(old_override.get("field")) == field
                and not old_override.get("superseded_by")
            ):
                old_override["superseded_by"] = clean_request_id
        override_row = {
            "request_id": clean_request_id,
            "field": field,
            "value": int(validated_value),
            "approved_by": clean_approved_by,
            "approval_reference": clean_approval_reference,
            "approved_at": _iso(current),
            "expires_at": _iso(expiry),
            "network_io": False,
            "live_execution_enabled": False,
        }
        state["approved_overrides"].append(override_row)
        state["updated_at"] = _iso(current)
        _save_state(path, state)
        _append_audit(
            audit_path,
            {
                "timestamp": _iso(current),
                "event": "policy_change_decision_recorded",
                "request_id": clean_request_id,
                "field": field,
                "value": int(validated_value),
                "decision": "approve",
                "approved_by": clean_approved_by,
                "approval_reference": clean_approval_reference,
                "status": "approved",
                "reason": "approved_by_human",
                "expires_at": _iso(expiry),
            },
        )
        return {
            "recorded": True,
            "accepted": True,
            "applied": True,
            "status": "approved",
            "reason": "approved_by_human",
            "request": _public_request(request_row),
            "effective_policy": _compute_effective(state, current)["values"],
            "human_approval_required": True,
            "live_execution_enabled": False,
            "network_io": False,
        }


def policy_governance_overview(
    state_file: str | Path,
    *,
    audit_file: str | Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return immutable boundaries, effective policy, requests and audit records."""

    path = Path(state_file)
    audit_path = _audit_path(path, audit_file)
    current = _utcnow(now)
    with _GOVERNANCE_LOCK:
        state, state_error = _load_state(path)
    effective = _compute_effective(state, current)
    configurable_fields = [
        {
            **dict(spec),
            "current_value": effective["values"][str(spec["field"])],
        }
        for spec in CONFIGURABLE_POLICY_SPECS
    ]
    requests = [
        _public_request(item) for item in reversed(state.get("requests", []))
    ]
    return {
        "schema_version": POLICY_GOVERNANCE_VERSION,
        "safety_invariants": {
            "synthetic_only": True,
            "external_network_execution": False,
            "live_execution_enabled": False,
            "human_approval_required_for_high_risk": True,
            "generative_ai_can_approve_transactions_or_block": False,
            "automatic_irreversible_blocking": False,
        },
        "immutable_safety_boundaries": [
            dict(item) for item in IMMUTABLE_SAFETY_BOUNDARIES
        ],
        "configurable_fields": configurable_fields,
        "defaults": effective["defaults"],
        "effective_policy": effective["values"],
        "active_overrides": effective["active_overrides"],
        "requests": requests,
        "pending_request_count": sum(
            1 for item in requests if item.get("status") == "pending_human_approval"
        ),
        "audit": _read_audit(audit_path),
        "human_approval_required": True,
        "live_execution_enabled": False,
        "network_io": False,
        "execution_mode": "policy_only_human_approval",
        "state_file": str(path),
        "state_error": state_error,
        "applied_to": [
            "portal_synthetic_request_budget",
            "portal_synthetic_campaigns_per_profile",
        ],
        "note": (
            "인간 승인은 합성 랩의 비위험 설정에만 적용됩니다. 불변 안전 경계는 "
            "승인으로 변경할 수 없으며 실제 네트워크·공격 실행 코드는 없습니다."
        ),
    }
