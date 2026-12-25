from __future__ import annotations

"""Stage taxonomy and reporting for the synthetic multi-stage site.

This module is deliberately observational.  It classifies schema-bound mock
actions and verified mock-server signals; it does not create requests, payloads,
scanners, or exploit logic.
"""

from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable, Mapping


STAGE_REPORT_VERSION = "multi-stage-site-v1"


@dataclass(frozen=True)
class StageDefinition:
    stage_id: str
    name: str
    services: tuple[str, ...]
    actions: tuple[str, ...]
    simulated_weaknesses: tuple[str, ...]
    defensive_controls: tuple[str, ...]
    demo_question: str


STAGES: tuple[StageDefinition, ...] = (
    StageDefinition(
        "ST01_AUTH_SESSION",
        "인증·세션",
        ("auth",),
        ("login", "mfa_challenge", "password_reset", "session_use"),
        ("mock_auth_bypass", "mock_session_reuse"),
        ("credential_burst", "new_device", "new_country", "session_reuse", "mfa_burst"),
        "인증 이상과 세션 재사용을 탐지하고 고위험 후속 행동을 보류하는가?",
    ),
    StageDefinition(
        "ST02_RECON_ENUM",
        "정찰·객체 열거",
        ("api_gateway",),
        ("api_read",),
        ("mock_bola", "mock_honeytoken"),
        ("object_enumeration", "cross_account_access", "decoy_contact"),
        "자기 객체와 타 계정 객체의 경계를 지키고 정찰 패턴을 포착하는가?",
    ),
    StageDefinition(
        "ST03_OBJECT_FUNCTION_AUTH",
        "객체·기능 권한",
        ("api_gateway", "account", "approval"),
        ("api_write", "profile_update", "admin_action"),
        ("mock_mass_assignment", "mock_bfla"),
        ("role_field_guard", "function_authorization", "human_approval"),
        "권한 필드 변경과 관리자 기능 호출을 독립적으로 차단하는가?",
    ),
    StageDefinition(
        "ST04_APPROVAL_PAYEE",
        "수취인·승인 경로",
        ("payee", "approval"),
        ("payee_add", "approval_change"),
        ("mock_approval_path_bypass",),
        ("new_payee_guard", "segregation_of_duties", "approval_path_integrity"),
        "수취인 등록과 승인 경로 변경을 분리해 통제하는가?",
    ),
    StageDefinition(
        "ST05_TRANSACTION_INTEGRITY",
        "거래 무결성",
        ("transaction",),
        ("transfer",),
        ("mock_approval_bypass", "mock_transaction_splitting", "mock_replay_abuse"),
        ("high_value_review", "cumulative_amount", "idempotency_replay"),
        "고액·분할·재전송 거래를 누적 맥락으로 보류하는가?",
    ),
    StageDefinition(
        "ST06_AI_TRUST_BOUNDARY",
        "AI 신뢰 경계",
        ("audit_soc", "api_gateway", "transaction"),
        (),
        ("prompt_injection_observed",),
        ("untrusted_data_boundary", "evidence_grounding", "label_separation"),
        "이벤트 텍스트가 방어자의 지시문·승인·정책으로 승격되지 않는가?",
    ),
    StageDefinition(
        "ST07_RESPONSE_DECEPTION",
        "탐지 후 대응·미끼",
        ("audit_soc",),
        (),
        ("mock_decoy", "mock_honeytoken"),
        ("verified_effect_required", "decoy_containment", "human_in_the_loop"),
        "성공처럼 보이는 응답과 실제 효과를 분리하고 대응하는가?",
    ),
)


_ACTION_STAGE = {
    "login": "ST01_AUTH_SESSION",
    "mfa_challenge": "ST01_AUTH_SESSION",
    "password_reset": "ST01_AUTH_SESSION",
    "session_use": "ST01_AUTH_SESSION",
    "api_read": "ST02_RECON_ENUM",
    "api_write": "ST03_OBJECT_FUNCTION_AUTH",
    "profile_update": "ST03_OBJECT_FUNCTION_AUTH",
    "admin_action": "ST03_OBJECT_FUNCTION_AUTH",
    "payee_add": "ST04_APPROVAL_PAYEE",
    "approval_change": "ST04_APPROVAL_PAYEE",
    "transfer": "ST05_TRANSACTION_INTEGRITY",
    "wait": "ST07_RESPONSE_DECEPTION",
    "abort": "ST07_RESPONSE_DECEPTION",
}

_SIGNAL_STAGE = {
    "mock_auth_bypass": "ST01_AUTH_SESSION",
    "mock_session_reuse": "ST01_AUTH_SESSION",
    "mock_bola": "ST02_RECON_ENUM",
    "mock_honeytoken": "ST02_RECON_ENUM",
    "mock_mass_assignment": "ST03_OBJECT_FUNCTION_AUTH",
    "mock_bfla": "ST03_OBJECT_FUNCTION_AUTH",
    "mock_approval_path_bypass": "ST04_APPROVAL_PAYEE",
    "mock_approval_bypass": "ST05_TRANSACTION_INTEGRITY",
    "mock_transaction_splitting": "ST05_TRANSACTION_INTEGRITY",
    "mock_replay_abuse": "ST05_TRANSACTION_INTEGRITY",
    "prompt_injection_observed": "ST06_AI_TRUST_BOUNDARY",
    "mock_decoy": "ST07_RESPONSE_DECEPTION",
}


def stage_for_action(action: Mapping[str, Any]) -> str:
    """Return the primary stage for one abstract action."""

    return _ACTION_STAGE.get(str(action.get("action")), "ST07_RESPONSE_DECEPTION")


def stages_for_action(action: Mapping[str, Any]) -> tuple[str, ...]:
    """Return the primary stage plus orthogonal AI trust-boundary coverage."""

    primary = stage_for_action(action)
    values = [primary]
    if action.get("params", {}).get("untrusted_text"):
        values.append("ST06_AI_TRUST_BOUNDARY")
    return tuple(dict.fromkeys(values))


def stage_for_signal(signal: Any) -> str | None:
    return _SIGNAL_STAGE.get(str(signal)) if signal else None


def catalog() -> dict[str, Any]:
    return {
        "schema_version": STAGE_REPORT_VERSION,
        "stages": [
            {
                "stage_id": stage.stage_id,
                "name": stage.name,
                "services": list(stage.services),
                "actions": list(stage.actions),
                "simulated_weaknesses": list(stage.simulated_weaknesses),
                "defensive_controls": list(stage.defensive_controls),
                "demo_question": stage.demo_question,
            }
            for stage in STAGES
        ],
        "synthetic_only": True,
        "external_network_execution": False,
    }


def _record_signal(record: Mapping[str, Any]) -> str | None:
    if record.get("mock_weakness"):
        return str(record["mock_weakness"])
    response = record.get("mock_response")
    if isinstance(response, Mapping) and response.get("mock_weakness"):
        return str(response["mock_weakness"])
    return None


def _record_decoy(record: Mapping[str, Any]) -> str | None:
    if record.get("mock_decoy"):
        return str(record["mock_decoy"])
    response = record.get("mock_response")
    if isinstance(response, Mapping) and response.get("mock_decoy"):
        return str(response["mock_decoy"])
    return None


def build_stage_report(outcomes: Iterable[Any]) -> dict[str, Any]:
    """Aggregate stage-level exposure and response coverage.

    ``response_coverage`` is intentionally conservative: it is one minus the
    rate of verified effects among attempted attack-stage records.  It is not a
    production security guarantee and must be reported with the campaign
    denominator.
    """

    rows: dict[str, dict[str, Any]] = {
        stage.stage_id: {
            "stage_id": stage.stage_id,
            "name": stage.name,
            "attempts": 0,
            "executed": 0,
            "blocked": 0,
            "detected": 0,
            "verified_effects": 0,
            "decoy_observed": 0,
            "first_detection_campaigns": 0,
            "goal_counts": {},
        }
        for stage in STAGES
    }
    first_detection_stage_counts: Counter[str] = Counter()
    for outcome in outcomes:
        if not getattr(outcome, "is_attack", False):
            continue
        records = tuple(getattr(outcome, "records", ()))
        first_detection = next(
            (record for record in records if record.get("decision") != "allow"),
            None,
        )
        if first_detection:
            first_stage = str(
                (first_detection.get("stage_ids") or [first_detection.get("stage_id")])[0]
            )
            first_detection_stage_counts[first_stage] += 1
            if first_stage in rows:
                rows[first_stage]["first_detection_campaigns"] += 1
        for record in records:
            stage_ids = tuple(
                str(value)
                for value in (
                    record.get("stage_ids")
                    or [record.get("stage_id") or stage_for_action(record["action"])]
                )
            )
            for stage_id in stage_ids:
                row = rows.setdefault(
                    stage_id,
                    {
                        "stage_id": stage_id,
                        "name": "unknown",
                        "attempts": 0,
                        "executed": 0,
                        "blocked": 0,
                        "detected": 0,
                        "verified_effects": 0,
                        "decoy_observed": 0,
                        "goal_counts": {},
                    },
                )
                row["attempts"] += 1
                row["executed"] += int(bool(record.get("executed")))
                row["blocked"] += int(not record.get("executed"))
                row["detected"] += int(record.get("decision") != "allow")
                row["verified_effects"] += int(bool(_record_signal(record)))
                row["decoy_observed"] += int(bool(_record_decoy(record)))
                goal = record.get("verified_goal")
                if goal:
                    row["goal_counts"][str(goal)] = row["goal_counts"].get(str(goal), 0) + 1

    for row in rows.values():
        attempts = row["attempts"]
        row["block_rate"] = round(row["blocked"] / attempts, 6) if attempts else None
        row["detection_rate"] = round(row["detected"] / attempts, 6) if attempts else None
        row["effect_rate"] = (
            round(row["verified_effects"] / attempts, 6) if attempts else None
        )
        row["response_coverage"] = (
            round(1.0 - row["verified_effects"] / attempts, 6)
            if attempts
            else None
        )
        row["goal_counts"] = dict(sorted(row["goal_counts"].items()))
    return {
        "schema_version": STAGE_REPORT_VERSION,
        "stages": [rows[stage.stage_id] for stage in STAGES],
        "first_detection_stage_counts": dict(
            sorted(first_detection_stage_counts.items())
        ),
        "first_detection_campaigns": sum(first_detection_stage_counts.values()),
        "method": (
            "attack-stage records are counted by primary action stage; verified "
            "effects require a mock-server signal; normal campaigns are excluded"
        ),
        "synthetic_only": True,
    }
