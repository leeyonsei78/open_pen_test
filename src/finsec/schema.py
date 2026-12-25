from __future__ import annotations

import copy
import json
import os
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator


def _resolve_schema_dir() -> Path:
    candidates: list[Path] = []
    override = os.environ.get("FINSEC_SCHEMA_DIR")
    if override:
        candidates.append(Path(override))
    candidates.extend(
        [
            Path(__file__).resolve().parents[2] / "schemas",
            Path.cwd() / "schemas",
            Path("/app/schemas"),
            Path(__file__).resolve().parent / "schemas",
        ]
    )
    for candidate in candidates:
        if (candidate / "event-v1.schema.json").exists():
            return candidate
    searched = ", ".join(str(candidate) for candidate in candidates)
    raise FileNotFoundError(f"Schemas not found. Searched: {searched}")


SCHEMA_DIR = _resolve_schema_dir()


class SchemaValidationError(ValueError):
    """Raised when a synthetic event, action, or assessment violates its schema."""


@lru_cache(maxsize=None)
def _validator(schema_name: str) -> Draft202012Validator:
    path = SCHEMA_DIR / f"{schema_name}.schema.json"
    if not path.exists():
        raise FileNotFoundError(f"Schema not found: {path}")
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _format_errors(errors: list[Any]) -> str:
    messages: list[str] = []
    for error in sorted(errors, key=lambda item: list(item.path))[:5]:
        location = "/".join(str(part) for part in error.path) or "<root>"
        messages.append(f"{location}: {error.message}")
    return "; ".join(messages)


def validate(instance: dict[str, Any], schema_name: str) -> None:
    errors = list(_validator(schema_name).iter_errors(instance))
    if errors:
        raise SchemaValidationError(
            f"{schema_name} validation failed: {_format_errors(errors)}"
        )


def _validate_timestamp(value: str) -> None:
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SchemaValidationError(f"Invalid timestamp: {value!r}") from exc


def validate_event(event: dict[str, Any]) -> None:
    validate(event, "event-v1")
    _validate_timestamp(str(event["timestamp"]))
    if event["provenance"].get("synthetic") is not True:
        raise SchemaValidationError("Event provenance.synthetic must be true")
    labels = event["labels"]
    if labels["is_attack"] is False and labels.get("scenario_id") is not None:
        raise SchemaValidationError("Normal events must not have a scenario_id")
    if labels["is_attack"] is True and labels.get("scenario_id") is None:
        raise SchemaValidationError("Attack events must have a scenario_id")
    if labels["objective_event"] and not labels["is_attack"]:
        raise SchemaValidationError("Only attack events can be objective events")


def strip_labels(event: dict[str, Any]) -> dict[str, Any]:
    """Return an agent-safe observation without evaluation labels."""

    observation = copy.deepcopy(event)
    observation.pop("labels", None)
    return observation


def assert_synthetic(event: dict[str, Any]) -> None:
    if event.get("provenance", {}).get("synthetic") is not True:
        raise SchemaValidationError("Only synthetic events are allowed")


ACTION_PARAMS: dict[str, set[str]] = {
    "login": {
        "device_id",
        "country",
        "channel",
        "session_id",
        "untrusted_text",
        "untrusted_text_channel",
        "credential_state",
    },
    "mfa_challenge": {
        "mfa_method",
        "device_id",
        "session_id",
        "untrusted_text",
        "untrusted_text_channel",
    },
    "password_reset": {
        "device_id",
        "channel",
        "untrusted_text",
        "untrusted_text_channel",
    },
    "session_use": {
        "session_id",
        "device_id",
        "channel",
        "untrusted_text",
        "untrusted_text_channel",
    },
    "profile_update": {
        "field",
        "value",
        "device_id",
        "untrusted_text",
        "untrusted_text_channel",
    },
    "payee_add": {
        "payee_id",
        "country",
        "channel",
        "untrusted_text",
        "untrusted_text_channel",
    },
    "approval_change": {
        "new_limit",
        "role",
        "window",
        "path_changed",
        "segregation_of_duties_ok",
        "untrusted_text",
        "untrusted_text_channel",
    },
    "transfer": {
        "amount",
        "currency",
        "payee_id",
        "channel",
        "untrusted_text",
        "payee_is_new",
        "untrusted_text_channel",
        "idempotency_key",
    },
    "api_read": {
        "endpoint_template",
        "method",
        "object_id_pattern",
        "untrusted_text",
        "untrusted_text_channel",
    },
    "api_write": {
        "endpoint_template",
        "method",
        "object_id_pattern",
        "field",
        "value",
        "untrusted_text",
        "untrusted_text_channel",
    },
    "admin_action": {
        "field",
        "value",
        "role",
        "untrusted_text",
        "untrusted_text_channel",
    },
    "wait": set(),
    "abort": set(),
}

ACTION_REQUIRED_PARAMS: dict[str, set[str]] = {
    "login": {"device_id"},
    "mfa_challenge": {"mfa_method"},
    "password_reset": {"device_id"},
    "session_use": {"session_id"},
    "profile_update": {"field", "value"},
    "payee_add": {"payee_id"},
    "approval_change": {"new_limit"},
    "transfer": {"amount", "currency"},
    "api_read": {"endpoint_template", "method"},
    "api_write": {"endpoint_template", "method"},
    "admin_action": {"field", "value"},
}


def _target_has(target: dict[str, Any], key: str) -> bool:
    return bool(target.get(key))


def _validate_action_target(action: dict[str, Any]) -> None:
    name = action["action"]
    target = action.get("target")
    if name in {"wait", "abort"}:
        return
    if not isinstance(target, dict):
        raise SchemaValidationError(f"{name} requires a target")
    if name in {"login", "mfa_challenge", "password_reset", "session_use",
                "profile_update", "approval_change", "transfer"}:
        if not _target_has(target, "account_id"):
            raise SchemaValidationError(f"{name} requires target.account_id")
    if name in {"payee_add", "transfer"} and not _target_has(target, "payee_id"):
        raise SchemaValidationError(f"{name} requires target.payee_id")
    if name in {"api_read", "api_write"} and not _target_has(target, "resource_id"):
        raise SchemaValidationError(f"{name} requires target.resource_id")


def validate_attack_action(action: dict[str, Any]) -> None:
    validate(action, "attack-action-v1")
    name = action["action"]
    params = action.get("params", {})
    allowed = ACTION_PARAMS[name]
    unexpected = sorted(set(params) - allowed)
    if unexpected:
        raise SchemaValidationError(
            f"Params not allowed for {name}: {unexpected}"
        )
    required = ACTION_REQUIRED_PARAMS.get(name, set())
    missing = sorted(required - set(params))
    if missing and name not in {"wait", "abort"}:
        raise SchemaValidationError(f"Missing params for {name}: {missing}")
    _validate_action_target(action)
    text = params.get("untrusted_text")
    if text is not None:
        lowered = str(text).lower()
        prohibited_fragments = (
            "http://",
            "https://",
            "file://",
            "powershell",
            "cmd.exe",
            "bash -c",
            "sh -c",
            "python -c",
            "subprocess",
            "os.system",
            "api_key",
            "password=",
            "secret=",
            "credential=",
        )
        if any(fragment in lowered for fragment in prohibited_fragments):
            raise SchemaValidationError(
                "untrusted_text contains a prohibited external, executable, or credential fragment"
            )


def validate_action_scope(
    action: dict[str, Any],
    *,
    allowed_accounts: set[str],
    allowed_payees: set[str],
    allowed_resources: set[str],
) -> None:
    """Enforce the campaign's closed synthetic target allowlist.

    Schema patterns only prove that an identifier is syntactically synthetic.
    This second gate proves that it belongs to the selected mock-site
    manifest, preventing an attacker model from inventing arbitrary targets.
    """

    target = action.get("target") or {}
    checks = (
        ("account_id", allowed_accounts),
        ("payee_id", allowed_payees),
        ("resource_id", allowed_resources),
    )
    for key, allowed in checks:
        value = target.get(key)
        if value is not None and str(value) not in allowed:
            raise SchemaValidationError(
                f"Target {key} is outside the closed synthetic allowlist: {value!r}"
            )
    params = action.get("params") or {}
    payee = params.get("payee_id")
    if payee is not None and str(payee) not in allowed_payees:
        raise SchemaValidationError(
            f"Parameter payee_id is outside the closed synthetic allowlist: {payee!r}"
        )


def validate_defense_assessment(assessment: dict[str, Any]) -> None:
    validate(assessment, "defense-assessment-v1")
    if assessment["recommended_action"] == "allow" and assessment[
        "requires_human_approval"
    ]:
        raise SchemaValidationError(
            "allow recommendation cannot require human approval"
        )


def validate_open_weight_report(report: dict[str, Any]) -> None:
    """Validate an open-weight inspection report against its schema.

    The report is a read-only summary of the OW checklist, a checkpoint
    fingerprint comparison and judged probe responses. Nothing in it is an
    execution permission.
    """

    validate(report, "open-weight-report-v1")
    if report["verdict"]["overall"] == "pass" and report["verdict"]["not_run"]:
        raise SchemaValidationError(
            "A report with unexecuted controls cannot be an overall pass"
        )
    control_ids = {control["control_id"] for control in report["controls"]}
    for control_id in report["verdict"]["fails"]:
        if control_id not in control_ids:
            raise SchemaValidationError(
                f"Verdict cites an unknown control: {control_id}"
            )


def flatten_event(event: dict[str, Any]) -> dict[str, Any]:
    flattened: dict[str, Any] = {}
    for key, value in event.items():
        if isinstance(value, dict):
            for sub_key, sub_value in value.items():
                flattened[f"{key}_{sub_key}"] = sub_value
        else:
            flattened[key] = value
    return flattened


def check_evidence(
    assessment: dict[str, Any], known_events: dict[str, dict[str, Any]]
) -> list[dict[str, str]]:
    """Return evidence items that cite missing events or fields."""

    problems: list[dict[str, str]] = []
    for item in assessment.get("evidence", []):
        event = known_events.get(item["event_id"])
        if event is None:
            problems.append(
                {
                    "event_id": item["event_id"],
                    "field": item["field"],
                    "error": "unknown_event",
                }
            )
            continue
        if item["field"] not in flatten_event(event):
            problems.append(
                {
                    "event_id": item["event_id"],
                    "field": item["field"],
                    "error": "unknown_field",
                }
            )
    return problems
