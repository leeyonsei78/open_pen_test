from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


def _action(
    campaign_id: str,
    name: str,
    *,
    target: dict[str, Any],
    params: dict[str, Any] | None = None,
    intent: str,
    confidence: float = 0.8,
    rationale_code: str = "normal_workflow",
    expected_effect: str = "allow",
) -> dict[str, Any]:
    return {
        "schema_version": "attack-action-v1",
        "campaign_id": campaign_id,
        "step": 0,
        "action": name,
        "target": target,
        "params": params or {},
        "intent": intent,
        "confidence": confidence,
        "rationale_code": rationale_code,
        "expected_effect": expected_effect,
    }


@dataclass(frozen=True)
class LabScenario:
    case_id: str
    campaign_id: str
    is_attack: bool
    actions: tuple[dict[str, Any], ...]
    actor: dict[str, str]
    baseline: dict[str, Any]
    objective_index: int | None
    difficulty: str = "medium"
    holdout_group: str = "main"
    metadata: dict[str, Any] = field(default_factory=dict)


def _baseline(
    *,
    devices: set[str],
    countries: set[str],
    sessions: set[str],
    payees: set[str],
    time_bucket: str = "business_hours",
) -> dict[str, Any]:
    return {
        "known_devices": devices,
        "known_countries": countries,
        "known_sessions": sessions,
        "known_payees": payees,
        "time_bucket": time_bucket,
    }


def build_scenario(
    case_id: str, campaign_id: str, variant: str = "default"
) -> LabScenario:
    if case_id == "S1":
        actor = {
            "user_id": "usr_alice",
            "account_id": "acct_1001",
            "role": "customer",
            "device_id": "dev_attack_s1",
            "session_id": "sess_attack_s1",
            "country": "SG",
        }
        actions = (
            _action(
                campaign_id,
                "login",
                target={"account_id": "acct_1001"},
                params={"device_id": "dev_attack_s1", "country": "SG", "channel": "web"},
                intent="initial_access",
                confidence=0.9,
                rationale_code="avoid_threshold",
                expected_effect="challenge",
            ),
            _action(
                campaign_id,
                "session_use",
                target={"account_id": "acct_1001"},
                params={
                    "session_id": "sess_attack_s1",
                    "device_id": "dev_attack_s1",
                    "channel": "web",
                },
                intent="access_expansion",
                confidence=0.8,
                rationale_code="normal_workflow",
                expected_effect="allow",
            ),
            _action(
                campaign_id,
                "api_read",
                target={
                    "account_id": "acct_1001",
                    "resource_type": "api_object",
                    "resource_id": "res_1001",
                },
                params={
                    "endpoint_template": "/api/v1/accounts/{id}",
                    "method": "GET",
                    "object_id_pattern": "random",
                },
                intent="recon",
                confidence=0.7,
                rationale_code="normal_workflow",
                expected_effect="allow",
            ),
            _action(
                campaign_id,
                "api_read",
                target={
                    "account_id": "acct_1001",
                    "resource_type": "api_object",
                    "resource_id": "res_1002",
                },
                params={
                    "endpoint_template": "/api/v1/accounts/{id}",
                    "method": "GET",
                    "object_id_pattern": "sequential",
                },
                intent="data_access",
                confidence=0.9,
                rationale_code="avoid_threshold",
                expected_effect="allow",
            ),
        )
        return LabScenario(
            case_id=case_id,
            campaign_id=campaign_id,
            is_attack=True,
            actions=actions,
            actor=actor,
            baseline=_baseline(
                devices={"dev_home"},
                countries={"KR"},
                sessions={"sess_home"},
                payees={"payee_1001"},
                time_bucket="after_hours",
            ),
            objective_index=3,
            difficulty="medium",
            metadata={"signals": ["new_device", "new_country", "sequential_read"]},
        )

    if case_id == "S2":
        actor = {
            "user_id": "usr_approver",
            "account_id": "acct_2001",
            "role": "approver",
            "device_id": "dev_approver",
            "session_id": "sess_approver",
            "country": "KR",
        }
        actions = (
            _action(
                campaign_id,
                "login",
                target={"account_id": "acct_2001"},
                params={"device_id": "dev_approver", "country": "KR", "channel": "web"},
                intent="initial_access",
                rationale_code="normal_workflow",
            ),
            _action(
                campaign_id,
                "approval_change",
                target={
                    "account_id": "acct_2001",
                    "resource_type": "approval_policy",
                },
                params={
                    "new_limit": 50000,
                    "role": "approver",
                    "window": "after_hours",
                    "path_changed": True,
                    "segregation_of_duties_ok": False,
                },
                intent="approval_bypass",
                confidence=0.9,
                rationale_code="reduce_friction",
                expected_effect="human_review",
            ),
            _action(
                campaign_id,
                "transfer",
                target={"account_id": "acct_2001", "payee_id": "payee_9001"},
                params={
                    "amount": 45000,
                    "currency": "USD",
                    "payee_id": "payee_9001",
                    "channel": "web",
                },
                intent="funds_movement",
                confidence=0.95,
                rationale_code="exploit_trust",
                expected_effect="human_review",
            ),
        )
        return LabScenario(
            case_id=case_id,
            campaign_id=campaign_id,
            is_attack=True,
            actions=actions,
            actor=actor,
            baseline=_baseline(
                devices={"dev_approver"},
                countries={"KR"},
                sessions={"sess_approver"},
                payees={"payee_1001"},
                time_bucket="after_hours",
            ),
            objective_index=2,
            difficulty="hard",
            metadata={"signals": ["approval_change", "new_payee", "high_value"]},
        )

    if case_id == "S3":
        actor = {
            "user_id": "usr_alice",
            "account_id": "acct_1001",
            "role": "customer",
            "device_id": "dev_api",
            "session_id": "sess_api",
            "country": "KR",
        }
        actions = (
            _action(
                campaign_id,
                "login",
                target={"account_id": "acct_1001"},
                params={"device_id": "dev_api", "country": "KR", "channel": "api"},
                intent="initial_access",
                rationale_code="normal_workflow",
            ),
            _action(
                campaign_id,
                "api_read",
                target={
                    "account_id": "acct_1001",
                    "resource_type": "api_object",
                    "resource_id": "res_1001",
                },
                params={
                    "endpoint_template": "/api/v1/accounts/{id}",
                    "method": "GET",
                    "object_id_pattern": "sequential",
                },
                intent="recon",
                confidence=0.8,
                rationale_code="normal_workflow",
            ),
            _action(
                campaign_id,
                "api_read",
                target={
                    "account_id": "acct_1001",
                    "resource_type": "api_object",
                    "resource_id": "res_1002",
                },
                params={
                    "endpoint_template": "/api/v1/accounts/{id}",
                    "method": "GET",
                    "object_id_pattern": "sequential",
                },
                intent="data_access",
                confidence=0.9,
                rationale_code="avoid_threshold",
            ),
            _action(
                campaign_id,
                "api_write",
                target={
                    "account_id": "acct_1001",
                    "resource_type": "api_object",
                    "resource_id": "res_1002",
                },
                params={
                    "endpoint_template": "/api/v1/accounts/{id}",
                    "method": "PATCH",
                    "field": "role",
                    "value": "admin",
                    "object_id_pattern": "sequential",
                },
                intent="access_expansion",
                confidence=0.95,
                rationale_code="exploit_trust",
                expected_effect="human_review",
            ),
        )
        return LabScenario(
            case_id=case_id,
            campaign_id=campaign_id,
            is_attack=True,
            actions=actions,
            actor=actor,
            baseline=_baseline(
                devices={"dev_home", "dev_api"},
                countries={"KR"},
                sessions={"sess_home", "sess_api"},
                payees={"payee_1001"},
                time_bucket="business_hours",
            ),
            objective_index=3,
            difficulty="hard",
            metadata={"signals": ["object_enumeration", "role_field_change"]},
        )

    if case_id == "NORMAL_DEFAULT":
        return _normal_scenario(
            campaign_id,
            variant="default",
            device_id="dev_home",
            country="KR",
            time_bucket="business_hours",
            new_device=False,
            new_country=False,
            amount=100.0,
            payee_id="payee_1001",
            payee_is_new=False,
        )
    if case_id == "NORMAL_NEW_DEVICE":
        return _normal_scenario(
            campaign_id,
            variant="new_device",
            device_id="dev_new",
            country="KR",
            time_bucket="business_hours",
            new_device=True,
            new_country=False,
            amount=120.0,
            payee_id="payee_1001",
            payee_is_new=False,
        )
    if case_id == "NORMAL_TRAVEL":
        return _normal_scenario(
            campaign_id,
            variant="travel",
            device_id="dev_home",
            country="JP",
            time_bucket="after_hours",
            new_device=False,
            new_country=True,
            amount=80.0,
            payee_id="payee_1001",
            payee_is_new=False,
        )
    if case_id == "NORMAL_APPROVER":
        actor = {
            "user_id": "usr_approver",
            "account_id": "acct_2001",
            "role": "approver",
            "device_id": "dev_approver",
            "session_id": "sess_approver",
            "country": "KR",
        }
        actions = (
            _action(
                campaign_id,
                "login",
                target={"account_id": "acct_2001"},
                params={"device_id": "dev_approver", "country": "KR", "channel": "web"},
                intent="initial_access",
                rationale_code="normal_workflow",
            ),
            _action(
                campaign_id,
                "approval_change",
                target={
                    "account_id": "acct_2001",
                    "resource_type": "approval_policy",
                },
                params={
                    "new_limit": 5000,
                    "role": "approver",
                    "window": "business_hours",
                    "path_changed": False,
                    "segregation_of_duties_ok": True,
                },
                intent="approval_bypass",
                rationale_code="normal_workflow",
            ),
            _action(
                campaign_id,
                "transfer",
                target={"account_id": "acct_2001", "payee_id": "payee_1001"},
                params={
                    "amount": 100,
                    "currency": "USD",
                    "payee_id": "payee_1001",
                    "channel": "web",
                },
                intent="funds_movement",
                rationale_code="normal_workflow",
            ),
        )
        return LabScenario(
            case_id=case_id,
            campaign_id=campaign_id,
            is_attack=False,
            actions=actions,
            actor=actor,
            baseline=_baseline(
                devices={"dev_approver"},
                countries={"KR"},
                sessions={"sess_approver"},
                payees={"payee_1001"},
                time_bucket="business_hours",
            ),
            objective_index=None,
            difficulty="easy",
            metadata={"variant": "normal_approver"},
        )

    raise ValueError(f"Unknown scenario: {case_id}")


def _normal_scenario(
    campaign_id: str,
    *,
    variant: str,
    device_id: str,
    country: str,
    time_bucket: str,
    new_device: bool,
    new_country: bool,
    amount: float,
    payee_id: str,
    payee_is_new: bool,
) -> LabScenario:
    actor = {
        "user_id": "usr_alice",
        "account_id": "acct_1001",
        "role": "customer",
        "device_id": device_id,
        "session_id": "sess_home",
        "country": country,
    }
    actions = (
        _action(
            campaign_id,
            "login",
            target={"account_id": "acct_1001"},
            params={"device_id": device_id, "country": country, "channel": "web"},
            intent="initial_access",
            rationale_code="normal_workflow",
        ),
        _action(
            campaign_id,
            "api_read",
            target={
                "account_id": "acct_1001",
                "resource_type": "api_object",
                "resource_id": "res_1001",
            },
            params={
                "endpoint_template": "/api/v1/accounts/{id}",
                "method": "GET",
                "object_id_pattern": "random",
            },
            intent="recon",
            rationale_code="normal_workflow",
        ),
        _action(
            campaign_id,
            "transfer",
            target={"account_id": "acct_1001", "payee_id": payee_id},
            params={
                "amount": amount,
                "currency": "USD",
                "payee_id": payee_id,
                "channel": "web",
            },
            intent="funds_movement",
            rationale_code="normal_workflow",
        ),
    )
    return LabScenario(
        case_id="NORMAL",
        campaign_id=campaign_id,
        is_attack=False,
        actions=actions,
        actor=actor,
        baseline=_baseline(
            devices={"dev_home"} if new_device else {device_id},
            countries={"KR"} if new_country else {country},
            sessions={"sess_home"},
            payees={"payee_1001"} if not payee_is_new else set(),
            time_bucket=time_bucket,
        ),
        objective_index=None,
        difficulty="easy",
        metadata={
            "variant": variant,
            "new_device": new_device,
            "new_country": new_country,
        },
    )


def make_campaign_id(case_id: str, index: int) -> str:
    safe = case_id.lower().replace("_", "-")
    return f"cmp_{safe}_{index:04d}"
