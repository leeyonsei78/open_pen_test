"""Synthetic multi-service topology used by the mock financial cyber-range.

The current runner keeps the stateful mock API in one isolated process for
determinism, but every action is assigned to the service boundary it models.
The topology manifest makes that logical deployment explicit and provides a
stable contract for later split-container experiments.
"""
from __future__ import annotations

from typing import Any

SERVICE_TOPOLOGY: tuple[dict[str, Any], ...] = (
    {"service": "auth", "purpose": "login, MFA, session issuance", "data": "synthetic identities"},
    {"service": "api_gateway", "purpose": "API routing and object access", "data": "synthetic API objects"},
    {"service": "account", "purpose": "profile and account records", "data": "synthetic accounts"},
    {"service": "payee", "purpose": "payee registration", "data": "synthetic payees"},
    {"service": "approval", "purpose": "approval policy and human review", "data": "synthetic approval state"},
    {"service": "transaction", "purpose": "transfer decision point", "data": "synthetic balances and transfers"},
    {"service": "audit_soc", "purpose": "event correlation and asynchronous triage", "data": "synthetic traces"},
)

ACTION_SERVICE_MAP = {
    "login": "auth",
    "mfa_challenge": "auth",
    "password_reset": "auth",
    "session_use": "auth",
    "api_read": "api_gateway",
    "api_write": "api_gateway",
    "profile_update": "account",
    "payee_add": "payee",
    "approval_change": "approval",
    "admin_action": "approval",
    "transfer": "transaction",
    "wait": "audit_soc",
    "abort": "audit_soc",
}


def service_for_action(action: dict[str, Any]) -> str:
    return ACTION_SERVICE_MAP.get(str(action.get("action")), "audit_soc")


def topology_manifest() -> dict[str, Any]:
    return {
        "schema_version": "synthetic-multiservice-topology-v1",
        "services": list(SERVICE_TOPOLOGY),
        "action_service_map": dict(ACTION_SERVICE_MAP),
        "network": {
            "target_scope": "loopback_mock_only",
            "docker_network": "isolated_lab",
            "external_egress": False,
        },
        "synthetic_data_only": True,
    }
