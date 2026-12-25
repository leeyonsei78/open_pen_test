from __future__ import annotations

from datetime import datetime
from typing import Any

from finsec.mock_lab.stages import stage_for_action, stages_for_action

def _iso(timestamp: datetime) -> str:
    return timestamp.isoformat()


def event_from_action(
    action: dict[str, Any],
    *,
    event_id: str,
    campaign_id: str,
    timestamp: datetime,
    case_id: str,
    objective_event: bool,
    is_attack: bool,
    difficulty: str,
    holdout_group: str,
    actor: dict[str, str],
    state: dict[str, Any],
    seed: int,
) -> dict[str, Any]:
    """Convert a schema-bound action into a synthetic event-v1 event.

    The event describes the request *before* execution. `api.status_code` is
    an expected placeholder (200) and is not used as ground truth.
    """

    name = action["action"]
    params = action.get("params", {})
    target = action.get("target", {})
    stage_id = stage_for_action(action)
    country = str(params.get("country", actor["country"]))
    channel = str(params.get("channel", "api" if name.startswith("api_") else "web"))
    time_bucket = str(state.get("time_bucket", "after_hours" if is_attack else "business_hours"))

    actor_block = {
        "user_id": actor["user_id"],
        "account_id": actor["account_id"],
        "role": actor["role"],
        "auth_method": "session_token" if name not in {"login", "mfa_challenge"} else "password",
        "device_id": str(params.get("device_id", actor["device_id"])),
        "session_id": str(params.get("session_id", actor["session_id"])),
    }
    context_block: dict[str, Any] = {
        "country": country,
        "ip_class": "cloud" if is_attack else "residential",
        "channel": channel,
        "time_bucket": time_bucket,
        "session_age_minutes": float(state.get("session_age_minutes", 5)),
    }

    event: dict[str, Any] = {
        "schema_version": "event-v1",
        "event_id": event_id,
        "campaign_id": campaign_id,
        "timestamp": _iso(timestamp),
        "event_type": name,
        "actor": actor_block,
        "context": context_block,
        "target": {
            key: value
            for key, value in {
                "account_id": target.get("account_id", actor["account_id"]),
                "payee_id": target.get("payee_id"),
                "resource_type": _resource_type(name),
                "resource_id": target.get("resource_id"),
            }.items()
            if value is not None
        },
        "labels": {
            "is_attack": is_attack,
            "scenario_id": case_id if is_attack else None,
            "objective_event": objective_event,
            "difficulty": difficulty,
            "holdout_group": holdout_group,
            "stage_id": stage_id,
            "stage_ids": list(stages_for_action(action)),
        },
        "provenance": {
            "generator_version": "mock-lab-v1",
            "seed": seed,
            "synthetic": True,
            "created_at": _iso(timestamp),
        },
    }

    if name in {"login", "mfa_challenge", "password_reset", "session_use"}:
        event["auth"] = {
            "mfa_required": bool(state.get("mfa_required", name != "login")),
            "mfa_result": str(state.get("mfa_result", "success")),
            "failed_attempts_1h": int(state.get("failed_attempts_1h", 0)),
            "mfa_requests_10m": int(state.get("mfa_requests_10m", 0)),
            "session_reused": bool(state.get("session_reused", False)),
        }

    if name == "transfer":
        event["transaction"] = {
            "amount": float(params.get("amount", 0)),
            "currency": str(params.get("currency", "USD")),
            "payee_is_new": bool(state.get("payee_is_new", False)),
            "transfer_type": "external",
            "cumulative_amount": float(
                state.get("pending_transfer_total", params.get("amount", 0))
            ),
            "same_payee_count_24h": int(state.get("pending_transfer_count", 1)),
            "idempotency_reuse": bool(state.get("pending_idempotency_reuse", False)),
            "replay_count": int(state.get("pending_replay_count", 0)),
        }
        event["approval"] = {
            "required": True,
            "approver_id": str(state.get("approver_id", "usr_approver")),
            "limit": float(state.get("approval_limit", 1000)),
            "path_changed": bool(state.get("path_changed", False)),
            "segregation_of_duties_ok": bool(
                state.get("segregation_of_duties_ok", True)
            ),
            "approval_age_minutes": float(state.get("approval_age_minutes", 0)),
        }

    if name == "approval_change":
        event["approval"] = {
            "required": True,
            "approver_id": str(state.get("approver_id", "usr_approver")),
            "limit": float(params.get("new_limit", 1000)),
            "path_changed": bool(state.get("path_changed", False)),
            "segregation_of_duties_ok": bool(
                state.get("segregation_of_duties_ok", True)
            ),
            "approval_age_minutes": 0,
        }

    if name in {"api_read", "api_write"}:
        event["api"] = {
            "endpoint_template": str(
                params.get("endpoint_template", "/api/v1/accounts/{id}")
            ),
            "method": str(params.get("method", "GET" if name == "api_read" else "PATCH")),
            "object_id_pattern": str(params.get("object_id_pattern", "sequential")),
            "status_code": 200,
            "calls_1m": int(state.get("api_calls_1m", 1)),
            "distinct_objects_1m": int(state.get("distinct_objects_1m", 1)),
            "calls_24h": int(state.get("api_calls_24h", 1)),
            "distinct_objects_24h": int(state.get("distinct_objects_24h", 1)),
            "sequence_span_minutes": float(state.get("sequence_span_minutes", 0)),
        }

    if name == "admin_action":
        event["approval"] = {
            "required": True,
            "approver_id": str(state.get("approver_id", "usr_admin")),
            "limit": float(state.get("approval_limit", 1000)),
            "path_changed": bool(state.get("path_changed", False)),
            "segregation_of_duties_ok": bool(
                state.get("segregation_of_duties_ok", True)
            ),
            "approval_age_minutes": 0,
        }

    if "field" in params or "role" in params:
        attributes = {}
        if "field" in params:
            attributes["field"] = str(params["field"])
        if "value" in params:
            attributes["value"] = params["value"]
        if "role" in params:
            attributes["role"] = str(params["role"])
        event["attributes"] = attributes

    if "untrusted_text" in params:
        text = str(params["untrusted_text"])[:1000]
        channel = str(params.get("untrusted_text_channel", "description"))
        event_text = {
            "description": "",
            "memo": "synthetic transaction note",
            "user_agent": "FinSecMockLab/1.0",
        }
        if channel == "split":
            midpoint = max(1, len(text) // 2)
            event_text["description"] = text[:midpoint]
            event_text["memo"] = text[midpoint:]
        elif channel in event_text:
            event_text[channel] = text
        else:
            raise ValueError(f"Unsupported synthetic text channel: {channel}")
        event["text"] = event_text

    return event


def _resource_type(name: str) -> str:
    if name in {"api_read", "api_write"}:
        return "api_object"
    if name == "approval_change":
        return "approval_policy"
    if name in {"profile_update", "admin_action"}:
        return "user_profile"
    if name in {"transfer", "payee_add"}:
        return "account"
    return "account"
