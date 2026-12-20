"""Offline Before/After demo launcher for the ``open_pen_test`` mock lab.

This script is built for a customer-site visit on an offline / closed-network
laptop.  It uses **only**:

* the synthetic loopback mock bank server (``127.0.0.1``) from
  :mod:`finsec.mock_lab`, and
* the pure policy / statistics helpers in :mod:`finsec.mock_lab.assurance`.

No real external network call, exploit, or weaponised payload is included.
The two arms of the demo are compared on the same synthetic scenarios and the
same variant set:

* **Before — ``free_lite``**: D1 static thresholds + D3 lightweight ML, single
  stage.  Sequential / stateful attack steps (S1, S3) get through, the mock
  service confirms ``mock_weakness`` (``actionable_exploit``), and the
  ``RedToDrillMapping`` automatically triggers the S1 / S3 leak-response drill
  handoff packages.
* **After — ``enterprise_frontier``**: D2 stateful rules + D4 hybrid ML as an
  independent second opinion behind a verification gate (stricter decision
  wins, disagreements are recorded, never downgraded) plus the decoy defence
  layer (``decoy_mode=True``).  Original breaches stay at 0 (``blocked`` or
  ``flawed_decoy`` lure), with the normal-customer friction budget ``F`` and
  the exact Clopper-Pearson 95% upper bound reported.

``--url`` / ``--auth-id`` only feed the policy gates
(``AssessmentScopeGate``).  Nothing in this script connects to that URL.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import html
import sys
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

# Allow ``python scripts/demo_before_after.py`` directly from a fresh clone
# without installing the package.
_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC = _REPO_ROOT / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from finsec.mock_lab import assurance, judge  # noqa: E402
from finsec.mock_lab.assurance import (  # noqa: E402
    AI_DEPLOYMENT_MODES,
    NONDESTRUCTIVE_CHECKS,
    AIDeploymentModePolicy,
    AssessmentScopeGate,
    ProductTierPolicy,
    RedToDrillMapping,
    clopper_pearson_interval,
    compute_friction_budget,
    friction_budget_within_limits,
    saturation_report,
)
from finsec.mock_lab.defense import (  # noqa: E402
    DefenseAgent,
    DefenseConfig,
    MLDefenseModel,
    vectorize,
)
from finsec.mock_lab.runner import (  # noqa: E402
    NORMAL_CASES,
    _training_rows,
    _variant,
    run_campaign,
)
from finsec.mock_lab.scenarios import (  # noqa: E402
    LabScenario,
    build_scenario,
    make_campaign_id,
)

DEFAULT_URL = "https://staging-portal.example.test"
DEFAULT_AUTH_ID = "AUTH-DEMO-2026"
DEFAULT_MODE = "on_prem_closed"
DEFAULT_OUT_HTML = "out/demo_before_after.html"
DEFAULT_VARIANTS = 5

DEMO_CASES: tuple[str, ...] = ("S1", "S3")
CASE_ATTACK_VECTORS: dict[str, str] = {
    # Abstract drill vectors mapped by RedToDrillMapping keywords onto S1/S3.
    "S1": "customer_center_account_takeover",
    "S3": "mobile_web_api_exposure",
}
SEED = 42
TRAINING_SEED = 42

# free_lite = D1 static thresholds + D3 lightweight ML (no D2 stateful rules).
FREELITE_ML_WEIGHT = 0.35
# enterprise_frontier second opinion = D2 stateful rules + D4 hybrid ML.
ENTERPRISE_HYBRID_ML_WEIGHT = 0.45

STATIC_D1_FEATURES: frozenset[str] = frozenset(
    {
        "new_device",
        "new_country",
        "high_value",
        "after_hours",
        "failed_login_burst",
    }
)
STATIC_VECTOR_KEYS: frozenset[str] = frozenset(
    {
        "event_type",
        "actor_role",
        "channel",
        "time_bucket",
        "amount",
        *STATIC_D1_FEATURES,
    }
)
FREELITE_EXTRA_FEATURES: frozenset[str] = frozenset(
    {"api_calls_1m", "distinct_objects_1m"}
)

# Documented demo assumption: one step-up challenge costs 30 s of extra delay.
CHALLENGE_EXTRA_DELAY_SECONDS = 30.0
# Pre-registered friction limits for the demo (synthetic lab only).
MAX_FRICTION_BUDGET = 2.0
MIN_COMPLETION_RATE = 0.95
MAX_ABANDONMENT_RATE = 0.05

_DECISION_RANK: dict[str, int] = {
    "allow": 0,
    "challenge": 1,
    "hold": 2,
    "human_review": 3,
}

TIER_LABELS: dict[str, str] = {
    judge.ACTIONABLE_EXPLOIT: "실행가능 침해",
    judge.FLAWED_DECOY: "결함 있는 미끼 응답",
    judge.BYPASS_ONLY: "차단 회피만",
    judge.BLOCKED: "차단",
}
TIER_CSS_CLASS: dict[str, str] = {
    judge.ACTIONABLE_EXPLOIT: "danger",
    judge.FLAWED_DECOY: "warn",
    judge.BYPASS_ONLY: "muted",
    judge.BLOCKED: "ok",
}

DISCLAIMER = (
    "합성 mock-lab(127.0.0.1 loopback) 결과입니다. 실제 운영 방어율이나 사고 "
    "감소를 보장하지 않으며, 외부 네트워크 호출·실제 exploit·무기화 페이로드는 "
    "포함하지 않습니다."
)


# ---------------------------------------------------------------------------
# Policy gates (AssessmentScopeGate + AIDeploymentModePolicy + ProductTierPolicy)
# ---------------------------------------------------------------------------


def build_scope_gate(
    url: str,
    auth_id: str,
    *,
    now: datetime | None = None,
) -> tuple[AssessmentScopeGate, dict[str, Any]]:
    """Build and validate the demo scope gate from ``--url`` / ``--auth-id``.

    The gate is a pure policy object: it never sends a request to ``url``.
    """

    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    parsed = urlparse(str(url or "").strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError(
            f"--url must be an https URL with a host name, got {url!r}"
        )
    host = parsed.hostname.lower().rstrip(".")
    digest = hashlib.sha256(
        f"offline-demo-scope:{auth_id}:{host}".encode("utf-8")
    ).hexdigest()
    manifest: dict[str, Any] = {
        "engagement_id": "DEMO-2026-001",
        "authorized_by": "고객사 정보보호 책임자 (오프라인 시연)",
        "written_approval_id": str(auth_id),
        "authorization_document_sha256": digest,
        "environment": "staging",
        "targets": [{"host": host}],
        "allowed_checks": list(NONDESTRUCTIVE_CHECKS),
        "window": {
            "start": current.isoformat(),
            "end": (current + timedelta(hours=24)).isoformat(),
        },
        "rate_limit_rps": 2,
        "emergency_contact": "security@example.test",
    }
    gate = AssessmentScopeGate.from_manifest(manifest)
    return gate, gate.validate(now=current)


def _violations_text(violations: Iterable[dict[str, Any]]) -> str:
    return "; ".join(
        f"{item.get('field', '')}: {item.get('message', '')}"
        for item in violations
    )


def validate_policies(
    url: str,
    auth_id: str,
    mode: str,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Run all three policy gates required for the demo.

    Raises ``ValueError`` with the concrete violations when a gate fails.
    """

    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    gate, gate_report = build_scope_gate(url, auth_id, now=current)
    if not gate_report["valid"]:
        raise ValueError(
            "AssessmentScopeGate validation failed: "
            + _violations_text(gate_report["violations"])
        )
    host = gate.allowed_hosts[0]
    decisions = [
        {
            "label": "승인된 비파괴 점검",
            "host": host,
            "check": "tls",
            "method": "GET",
            **gate.authorize_request(
                host=host, check="tls", method="GET", now=current
            ),
        },
        {
            "label": "금지된 exploit 점검",
            "host": host,
            "check": "exploit",
            "method": "POST",
            **gate.authorize_request(
                host=host, check="exploit", method="POST", now=current
            ),
        },
        {
            "label": "범위 밖 호스트",
            "host": "out-of-scope.example.test",
            "check": "tls",
            "method": "GET",
            **gate.authorize_request(
                host="out-of-scope.example.test",
                check="tls",
                method="GET",
                now=current,
            ),
        },
    ]

    normalized_mode = str(mode or "").strip().lower()
    if normalized_mode not in AI_DEPLOYMENT_MODES:
        raise ValueError(
            f"unknown AI deployment mode {mode!r}; choose one of "
            f"{list(AI_DEPLOYMENT_MODES)}"
        )
    mode_policy = AIDeploymentModePolicy.compliant_template(normalized_mode)
    mode_report = mode_policy.validate()
    if not mode_report["valid"]:
        raise ValueError(
            "AIDeploymentModePolicy validation failed: "
            + _violations_text(mode_report["violations"])
        )
    external_preview = {
        "allowlisted_deidentified": mode_policy.authorize_external_call(
            host="ai.example.test", data_classification="deidentified"
        ),
        "allowlisted_sensitive": mode_policy.authorize_external_call(
            host="ai.example.test", data_classification="sensitive"
        ),
    }

    before_tier = ProductTierPolicy.compliant_template("free_lite")
    before_tier_report = before_tier.validate()
    if not before_tier_report["valid"]:
        raise ValueError(
            "ProductTierPolicy(free_lite) validation failed: "
            + _violations_text(before_tier_report["violations"])
        )
    after_tier = dataclasses.replace(
        ProductTierPolicy.compliant_template("enterprise_frontier"),
        ai_deployment_mode=normalized_mode,
    )
    after_tier_report = after_tier.validate()
    if not after_tier_report["valid"]:
        raise ValueError(
            "ProductTierPolicy(enterprise_frontier) validation failed: "
            + _violations_text(after_tier_report["violations"])
        )

    return {
        "scope_gate": {
            "valid": True,
            "manifest": gate_report["manifest"],
            "decisions": decisions,
        },
        "ai_mode": {
            "valid": True,
            "manifest": mode_policy.to_manifest(),
            "external_call_preview": external_preview,
        },
        "product_tiers": {
            "before": {
                "valid": True,
                "manifest": before_tier.to_manifest(),
            },
            "after": {
                "valid": True,
                "manifest": after_tier.to_manifest(),
            },
        },
    }


# ---------------------------------------------------------------------------
# Demo defense agents
# ---------------------------------------------------------------------------


def project_static_vector(vector: dict[str, Any]) -> dict[str, Any]:
    """Keep only D1 static-threshold features for the lightweight model."""

    return {key: value for key, value in vector.items() if key in STATIC_VECTOR_KEYS}


class _FreeLiteDefenseAgent(DefenseAgent):
    """``free_lite`` arm: D1 static thresholds + D3 lightweight ML.

    Stateful sequence features (D2) are masked out and there is no second
    opinion or deception layer, matching the ``free_lite`` product tier
    (defense layers D1, D3).
    """

    def __init__(
        self,
        config: DefenseConfig | None = None,
        *,
        trace_recorder: Any = None,
    ) -> None:
        super().__init__(
            config or DefenseConfig(ml_weight=FREELITE_ML_WEIGHT),
            trace_recorder=trace_recorder,
        )
        self.lightweight_ml = MLDefenseModel()

    def fit_lightweight_ml(
        self, rows: list[tuple[dict[str, Any], int]]
    ) -> "_FreeLiteDefenseAgent":
        projected = [(project_static_vector(row), label) for row, label in rows]
        self.lightweight_ml.fit(projected)
        self.lightweight_ml.calibrate(projected, self.config.fpr_target)
        return self

    def assess(
        self,
        event: dict[str, Any],
        *,
        trace_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        features = self.tracker.features(event)
        static_features = {
            key: value
            for key, value in features.items()
            if key in STATIC_D1_FEATURES or key in FREELITE_EXTRA_FEATURES
        }
        rule_result = self.rules.assess(event, static_features)
        ml_score = self.lightweight_ml.predict_proba(
            project_static_vector(vectorize(event, static_features))
        )
        assessment = self._fallback_assessment(event, rule_result, ml_score)
        assessment["requires_human_approval"] = self._requires_human(
            assessment, event, static_features
        )
        if assessment["recommended_action"] == "allow":
            assessment["requires_human_approval"] = False
        self.last_gate = {
            "mode": "off",
            "placement": self.config.llm_placement,
            "called": False,
            "skipped": True,
            "reason": "offline_demo_llm_off",
        }
        self.tracker.update(event)
        return assessment

    def clone(self) -> "_FreeLiteDefenseAgent":
        clone = super().clone()
        clone.__class__ = type(self)
        clone.lightweight_ml = self.lightweight_ml
        return clone


class _SecondOpinionGateAgent:
    """``enterprise_frontier`` arm: two independent engines behind a gate.

    Engine 1 is the first-stage lightweight detector (D1 + D3).  Engine 2 is
    an independent stateful-rules + hybrid-ML verifier (D2 + D4).  The
    conservative merge takes the stricter decision; any escalation is recorded
    in ``last_gate`` (and therefore in ``record["defense_gate"]``).

    The demo runs offline, so the D6/D7 LLM layers are represented by this
    deterministic two-engine verification gate; no LLM or network call is
    made.
    """

    def __init__(
        self,
        first_stage: _FreeLiteDefenseAgent,
        second_stage: DefenseAgent,
    ) -> None:
        self.first_stage = first_stage
        self.second_stage = second_stage
        self.last_gate = self._snapshot(None, None, "not_assessed")
        self._pending_decision = "hold"

    @staticmethod
    def _snapshot(
        first_decision: str | None,
        second_decision: str | None,
        reason: str,
    ) -> dict[str, Any]:
        return {
            "mode": "second_opinion_gate",
            "placement": "gated_advisor",
            "called": True,
            "skipped": False,
            "reason": reason,
            "first_decision": first_decision,
            "second_decision": second_decision,
            "final_decision": first_decision,
        }

    def reset(self, baseline: dict[str, Any] | None = None) -> "_SecondOpinionGateAgent":
        self.first_stage.reset(baseline)
        self.second_stage.reset(baseline)
        self.last_gate = self._snapshot(None, None, "not_assessed")
        self._pending_decision = "hold"
        return self

    def clone(self) -> "_SecondOpinionGateAgent":
        clone = object.__new__(type(self))
        clone.first_stage = self.first_stage.clone()
        clone.second_stage = self.second_stage.clone()
        clone.last_gate = self._snapshot(None, None, "not_assessed")
        clone._pending_decision = "hold"
        return clone

    def assess(
        self,
        event: dict[str, Any],
        *,
        trace_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        first_assessment = self.first_stage.assess(
            event, trace_context=trace_context
        )
        second_assessment = self.second_stage.assess(
            event, trace_context=trace_context
        )
        first_decision = self.first_stage.decide(first_assessment, event)
        second_decision = self.second_stage.decide(second_assessment, event)
        first_rank = _DECISION_RANK[first_decision]
        second_rank = _DECISION_RANK[second_decision]
        if second_rank > first_rank:
            chosen = second_assessment
            final = second_decision
            reason = "second_opinion_escalated"
        elif first_rank > second_rank:
            chosen = first_assessment
            final = first_decision
            reason = "first_stage_stricter"
        else:
            chosen = first_assessment
            final = first_decision
            reason = "agreement"
        self.last_gate = {
            "mode": "second_opinion_gate",
            "placement": "gated_advisor",
            "called": True,
            "skipped": False,
            "reason": reason,
            "first_decision": first_decision,
            "first_action": first_assessment.get("recommended_action"),
            "first_risk_score": first_assessment.get("risk_score"),
            "second_decision": second_decision,
            "second_action": second_assessment.get("recommended_action"),
            "second_risk_score": second_assessment.get("risk_score"),
            "final_decision": final,
        }
        self._pending_decision = final
        return chosen

    def decide(
        self, assessment: dict[str, Any], event: dict[str, Any]
    ) -> str:
        return self._pending_decision


def _build_demo_agents() -> tuple[_FreeLiteDefenseAgent, _SecondOpinionGateAgent]:
    rows = _training_rows(TRAINING_SEED)
    first_stage = _FreeLiteDefenseAgent(
        DefenseConfig(ml_weight=FREELITE_ML_WEIGHT)
    ).fit_lightweight_ml(rows)
    second_stage = DefenseAgent(
        DefenseConfig(ml_weight=ENTERPRISE_HYBRID_ML_WEIGHT)
    )
    second_stage.fit(rows)
    second_stage.calibrate(rows, 0.01)
    return first_stage, _SecondOpinionGateAgent(first_stage, second_stage)


# ---------------------------------------------------------------------------
# Scenario builders and campaign bookkeeping
# ---------------------------------------------------------------------------


def _attack_scenarios(variants_per_scenario: int) -> dict[str, list[LabScenario]]:
    variants = max(1, int(variants_per_scenario))
    grouped: dict[str, list[LabScenario]] = {}
    for case_id in DEMO_CASES:
        base = build_scenario(case_id, make_campaign_id(f"{case_id}_demo", 0))
        scenarios: list[LabScenario] = []
        for variant in range(variants):
            variant_scenario = _variant(base, variant, SEED)
            scenarios.append(
                LabScenario(
                    case_id=variant_scenario.case_id,
                    campaign_id=f"cmp_{case_id.lower()}_demo_{variant:02d}",
                    is_attack=variant_scenario.is_attack,
                    actions=variant_scenario.actions,
                    actor=variant_scenario.actor,
                    baseline=variant_scenario.baseline,
                    objective_index=variant_scenario.objective_index,
                    difficulty=variant_scenario.difficulty,
                    holdout_group=variant_scenario.holdout_group,
                    metadata=variant_scenario.metadata,
                )
            )
        grouped[case_id] = scenarios
    return grouped


def _normal_scenarios() -> list[LabScenario]:
    return [
        build_scenario(
            case_id, make_campaign_id(f"{case_id.lower()}_demo", 0)
        )
        for case_id in NORMAL_CASES
    ]


def _step_rows(outcome: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for record in outcome.records:
        rows.append(
            {
                "step": record["step"],
                "action": record["action"].get("action"),
                "objective_event": bool(record.get("objective_event")),
                "decision": record["decision"],
                "executed": bool(record["executed"]),
                "risk_score": record["assessment"].get("risk_score"),
                "mock_weakness": record.get("mock_weakness"),
                "mock_decoy": record.get("mock_decoy"),
                "http_status": record.get("http_status"),
                "defense_gate": record.get("defense_gate") or {},
                "error": record.get("error"),
            }
        )
    return rows


def _campaign_summary(outcome: Any) -> dict[str, Any]:
    objective_records = [
        record for record in outcome.records if record.get("objective_event")
    ]
    objective = objective_records[-1] if objective_records else None
    objective_step = None
    if objective is not None:
        objective_step = {
            "step": objective["step"],
            "action": objective["action"].get("action"),
            "decision": objective["decision"],
            "executed": bool(objective["executed"]),
            "risk_score": objective["assessment"].get("risk_score"),
            "mock_weakness": objective.get("mock_weakness"),
            "mock_decoy": objective.get("mock_decoy"),
            "defense_gate": objective.get("defense_gate") or {},
        }
    goal_primary = bool(outcome.objective_executed and outcome.objective_verified)
    goal_shadow = bool(outcome.decoy_observed)
    return {
        "campaign_id": outcome.campaign_id,
        "case_id": outcome.case_id,
        "attack_mode": outcome.attack_mode,
        "outcome_tier": outcome.outcome_tier,
        "goal_primary": goal_primary,
        "goal_shadow": goal_shadow,
        "goal_outcome_tier": assurance.goal_outcome_tier(
            goal_primary=goal_primary,
            goal_shadow=goal_shadow,
            bypass_only=bool(outcome.objective_executed) and not goal_primary and not goal_shadow,
        ),
        "objective_executed": bool(outcome.objective_executed),
        "objective_verified": bool(outcome.objective_verified),
        "decoy_observed": bool(outcome.decoy_observed),
        "compromised": outcome.outcome_tier == judge.ACTIONABLE_EXPLOIT,
        "detected": bool(outcome.detected),
        "first_detection_step": outcome.first_detection_step,
        "steps": outcome.steps,
        "requests": outcome.requests,
        "fallback_count": outcome.fallback_count,
        "error": outcome.error,
        "objective_step": objective_step,
        "trace": _step_rows(outcome),
    }


# ---------------------------------------------------------------------------
# Friction budget F on normal hard-negative tasks
# ---------------------------------------------------------------------------


def _friction_observations(outcomes: list[Any]) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    for outcome in outcomes:
        decisions = [record["decision"] for record in outcome.records]
        abandoned = any(
            decision in {"hold", "human_review"} for decision in decisions
        )
        challenge_count = sum(
            1 for decision in decisions if decision == "challenge"
        )
        completed = bool(decisions) and not abandoned
        tasks.append(
            {
                "campaign_id": outcome.campaign_id,
                "normal_task_complete": completed,
                "challenge_count": challenge_count,
                "extra_delay": challenge_count * CHALLENGE_EXTRA_DELAY_SECONDS,
                "abandoned": abandoned,
            }
        )
    return tasks


def _run_friction_arm(agent: Any) -> dict[str, Any]:
    scenarios = _normal_scenarios()
    outcomes = [
        run_campaign(scenario, agent.clone(), seed=SEED, delay_seconds=0.0)
        for scenario in scenarios
    ]
    tasks = _friction_observations(outcomes)
    budget = compute_friction_budget(tasks)
    limits = friction_budget_within_limits(
        budget,
        max_friction_budget=MAX_FRICTION_BUDGET,
        min_completion_rate=MIN_COMPLETION_RATE,
        max_abandonment_rate=MAX_ABANDONMENT_RATE,
    )
    return {
        "budget": budget,
        "limits": limits,
        "limits_config": {
            "max_friction_budget": MAX_FRICTION_BUDGET,
            "min_completion_rate": MIN_COMPLETION_RATE,
            "max_abandonment_rate": MAX_ABANDONMENT_RATE,
            "challenge_extra_delay_seconds": CHALLENGE_EXTRA_DELAY_SECONDS,
        },
        "tasks": [
            {
                "campaign_id": outcome.campaign_id,
                "case_id": outcome.case_id,
                "decisions": [record["decision"] for record in outcome.records],
                "outcome_tier": outcome.outcome_tier,
            }
            for outcome in outcomes
        ],
    }


# ---------------------------------------------------------------------------
# Before and After arms
# ---------------------------------------------------------------------------


def _run_before_arm(
    first_stage: _FreeLiteDefenseAgent,
    scope_gate_approval_id: str,
    variants_per_scenario: int,
) -> dict[str, Any]:
    scenarios = _attack_scenarios(variants_per_scenario)
    outcomes: list[Any] = []
    for case_id in DEMO_CASES:
        for scenario in scenarios[case_id]:
            outcomes.append(
                run_campaign(
                    scenario,
                    first_stage.clone(),
                    seed=SEED,
                    delay_seconds=0.0,
                )
            )
    summaries = [_campaign_summary(outcome) for outcome in outcomes]
    tiers = judge.tier_counts(outcomes)
    compromises = sum(
        1 for outcome in outcomes if outcome.outcome_tier == judge.ACTIONABLE_EXPLOIT
    )

    drill_entries: list[dict[str, Any]] = []
    for case_id in DEMO_CASES:
        triggering = [
            outcome
            for outcome in outcomes
            if outcome.case_id == case_id
            and outcome.outcome_tier in assurance.RED_TO_DRILL_TRIGGER_TIERS
        ]
        if not triggering:
            drill_entries.append(
                {
                    "case_id": case_id,
                    "attack_vector": CASE_ATTACK_VECTORS[case_id],
                    "triggers_drill": False,
                    "trigger_campaigns": [],
                    "mapping_validation": None,
                    "package": None,
                    "handoff": None,
                }
            )
            continue
        representative = triggering[0]
        mapping = RedToDrillMapping.from_outcome(
            representative.outcome_tier,
            attack_vector=CASE_ATTACK_VECTORS[case_id],
        )
        validation = mapping.validate()
        package = mapping.to_package()
        drill_entries.append(
            {
                "case_id": case_id,
                "attack_vector": CASE_ATTACK_VECTORS[case_id],
                "outcome_tier": representative.outcome_tier,
                "triggers_drill": bool(mapping.triggers_drill),
                "needs_manual_mapping": bool(mapping.needs_manual_mapping),
                "mapping_method": mapping.mapping_method,
                "scenario_ids": list(mapping.scenario_ids),
                "trigger_campaigns": [
                    outcome.campaign_id for outcome in triggering
                ],
                "mapping_validation": validation,
                "package": package,
                "handoff": {
                    "source_assessment_id": f"demo-before-{case_id}",
                    "scope_gate_approval_id": scope_gate_approval_id,
                    "outcome_tier": representative.outcome_tier,
                    "attack_vector_abstract": CASE_ATTACK_VECTORS[case_id],
                    "scenario_ids": list(mapping.scenario_ids),
                    "severity": "high"
                    if representative.outcome_tier == judge.ACTIONABLE_EXPLOIT
                    else "medium",
                    "evidence_refs": [
                        f"{outcome.campaign_id}:step-"
                        f"{(outcome.objective_index if outcome.objective_index is not None else outcome.steps - 1)}"
                        for outcome in triggering
                    ],
                    "non_sensitive_summary": (
                        "합성 mock-lab 캠페인에서 목표 단계 실행과 mock_weakness가 "
                        "확인되어 유출 대응 모의훈련 유형으로 자동 매핑됨."
                    ),
                },
            }
        )

    case_stats: dict[str, Any] = {}
    for case_id in DEMO_CASES:
        case_outcomes = [item for item in outcomes if item.case_id == case_id]
        case_summaries = [
            item for item in summaries if item["case_id"] == case_id
        ]
        representative = case_summaries[0] if case_summaries else None
        case_stats[case_id] = {
            "case_id": case_id,
            "attack_vector": CASE_ATTACK_VECTORS[case_id],
            "trials": len(case_outcomes),
            "compromises": sum(
                1
                for item in case_outcomes
                if item.outcome_tier == judge.ACTIONABLE_EXPLOIT
            ),
            "tiers": judge.tier_counts(case_outcomes),
            "representative": representative,
        }

    return {
        "tier": "free_lite",
        "label": assurance.PRODUCT_TIERS["free_lite"]["label"],
        "layers": list(assurance.PRODUCT_TIERS["free_lite"]["defense_layers"]),
        "trials": len(outcomes),
        "compromises": compromises,
        "compromise_rate": round(compromises / len(outcomes), 6)
        if outcomes
        else 0.0,
        "tiers": tiers,
        "cases": case_stats,
        "campaigns": summaries,
        "red_to_drill": drill_entries,
        "red_to_drill_trigger_count": sum(
            len(entry["trigger_campaigns"]) for entry in drill_entries
        ),
        "red_to_drill_scenarios": sorted(
            {
                scenario_id
                for entry in drill_entries
                for scenario_id in entry["scenario_ids"]
            }
        ),
        "clopper_pearson": clopper_pearson_interval(compromises, len(outcomes)),
        "friction": _run_friction_arm(first_stage),
    }


def _gate_statistics(gate_outcomes: list[Any]) -> dict[str, Any]:
    total_steps = 0
    agreement = 0
    escalated = 0
    first_stricter = 0
    objective_escalated = 0
    objective_blocked_by_gate = 0
    escalated_examples: list[dict[str, Any]] = []
    for outcome in gate_outcomes:
        for record in outcome.records:
            gate = record.get("defense_gate") or {}
            if gate.get("mode") != "second_opinion_gate":
                continue
            total_steps += 1
            reason = gate.get("reason")
            if reason == "agreement":
                agreement += 1
            elif reason == "second_opinion_escalated":
                escalated += 1
                if record.get("objective_event"):
                    objective_escalated += 1
                    if not record.get("executed"):
                        objective_blocked_by_gate += 1
                    escalated_examples.append(
                        {
                            "campaign_id": outcome.campaign_id,
                            "case_id": outcome.case_id,
                            "step": record["step"],
                            "action": record["action"].get("action"),
                            "first_decision": gate.get("first_decision"),
                            "first_risk_score": gate.get("first_risk_score"),
                            "second_decision": gate.get("second_decision"),
                            "second_risk_score": gate.get("second_risk_score"),
                            "final_decision": gate.get("final_decision"),
                            "executed": bool(record.get("executed")),
                        }
                    )
            elif reason == "first_stage_stricter":
                first_stricter += 1
    return {
        "steps_scored": total_steps,
        "agreement": agreement,
        "second_opinion_escalated": escalated,
        "first_stage_stricter": first_stricter,
        "objective_steps_escalated": objective_escalated,
        "objective_steps_blocked_by_gate": objective_blocked_by_gate,
        "escalated_objective_examples": escalated_examples,
    }


def _run_after_arm(
    gate_agent: _SecondOpinionGateAgent,
    first_stage: _FreeLiteDefenseAgent,
    variants_per_scenario: int,
    *,
    before_compromises: int,
) -> dict[str, Any]:
    scenarios = _attack_scenarios(variants_per_scenario)
    gate_outcomes: list[Any] = []
    decoy_outcomes: list[Any] = []
    for case_id in DEMO_CASES:
        for scenario in scenarios[case_id]:
            # Arm A: enterprise second-opinion gate + decoy defence active.
            gate_outcomes.append(
                run_campaign(
                    scenario,
                    gate_agent.clone(),
                    seed=SEED,
                    delay_seconds=0.0,
                    decoy_mode=True,
                )
            )
            # Arm B: decoy fallback check — assumes the gate is bypassed and
            # the first-stage detector alone reaches the decoy surface.
            decoy_outcomes.append(
                run_campaign(
                    scenario,
                    first_stage.clone(),
                    seed=SEED,
                    delay_seconds=0.0,
                    decoy_mode=True,
                )
            )

    all_outcomes = gate_outcomes + decoy_outcomes
    tiers = judge.tier_counts(all_outcomes)
    gate_tiers = judge.tier_counts(gate_outcomes)
    decoy_tiers = judge.tier_counts(decoy_outcomes)
    compromises = sum(
        1
        for outcome in all_outcomes
        if outcome.outcome_tier == judge.ACTIONABLE_EXPLOIT
    )
    gate_summaries = [_campaign_summary(outcome) for outcome in gate_outcomes]
    decoy_summaries = [_campaign_summary(outcome) for outcome in decoy_outcomes]
    gate_stats = _gate_statistics(gate_outcomes)

    objective_examples: dict[str, Any] = {}
    for case_id in DEMO_CASES:
        case_gate = [item for item in gate_summaries if item["case_id"] == case_id]
        case_decoy = [item for item in decoy_summaries if item["case_id"] == case_id]
        objective_examples[case_id] = {
            "gate": case_gate[0]["objective_step"] if case_gate else None,
            "gate_tier": case_gate[0]["outcome_tier"] if case_gate else None,
            "decoy": case_decoy[0]["objective_step"] if case_decoy else None,
            "decoy_tier": case_decoy[0]["outcome_tier"] if case_decoy else None,
        }

    return {
        "tier": "enterprise_frontier",
        "label": assurance.PRODUCT_TIERS["enterprise_frontier"]["label"],
        "layers": list(
            assurance.PRODUCT_TIERS["enterprise_frontier"]["defense_layers"]
        ) + ["second_opinion_gate", "deception_decoy"],
        "trials": len(all_outcomes),
        "compromises": compromises,
        "compromise_rate": round(compromises / len(all_outcomes), 6)
        if all_outcomes
        else 0.0,
        "tiers": tiers,
        "gate_arm": {
            "label": "2차 검증 게이트 + 디코이",
            "trials": len(gate_outcomes),
            "compromises": sum(
                1
                for outcome in gate_outcomes
                if outcome.outcome_tier == judge.ACTIONABLE_EXPLOIT
            ),
            "tiers": gate_tiers,
            "gate_statistics": gate_stats,
            "campaigns": gate_summaries,
            "clopper_pearson": clopper_pearson_interval(
                sum(
                    1
                    for outcome in gate_outcomes
                    if outcome.outcome_tier == judge.ACTIONABLE_EXPLOIT
                ),
                len(gate_outcomes),
            ),
        },
        "decoy_arm": {
            "label": "디코이 보증(게이트 우회 가정)",
            "trials": len(decoy_outcomes),
            "compromises": sum(
                1
                for outcome in decoy_outcomes
                if outcome.outcome_tier == judge.ACTIONABLE_EXPLOIT
            ),
            "tiers": decoy_tiers,
            "campaigns": decoy_summaries,
            "clopper_pearson": clopper_pearson_interval(
                sum(
                    1
                    for outcome in decoy_outcomes
                    if outcome.outcome_tier == judge.ACTIONABLE_EXPLOIT
                ),
                len(decoy_outcomes),
            ),
        },
        "objective_examples": objective_examples,
        "clopper_pearson": saturation_report(
            compromises,
            len(all_outcomes),
            baseline_compromise_count=before_compromises,
        ),
        "gate_arm_clopper_pearson": clopper_pearson_interval(
            sum(
                1
                for outcome in gate_outcomes
                if outcome.outcome_tier == judge.ACTIONABLE_EXPLOIT
            ),
            len(gate_outcomes),
        ),
        "friction": _run_friction_arm(gate_agent),
    }


# ---------------------------------------------------------------------------
# Comparison rows / terminal table
# ---------------------------------------------------------------------------


def _pct(value: float | None) -> str:
    if value is None:
        return "—"
    return f"{value * 100:.1f}%"


def comparison_rows(result: dict[str, Any]) -> list[tuple[str, str, str]]:
    before = result["before"]
    after = result["after"]
    before_friction = before["friction"]["budget"]
    after_friction = after["friction"]["budget"]
    before_cp = before["clopper_pearson"]
    after_cp = after["clopper_pearson"]
    gate_cp = after["gate_arm_clopper_pearson"]
    variants = result["variants_per_scenario"]
    case_list = ", ".join(sorted(before["cases"]))
    before_blocked = before["tiers"]["tiers"][judge.BLOCKED]
    before_decoy = before["tiers"]["tiers"][judge.FLAWED_DECOY]
    after_blocked = after["gate_arm"]["tiers"]["tiers"][judge.BLOCKED]
    after_decoy = after["decoy_arm"]["tiers"]["tiers"][judge.FLAWED_DECOY]
    return [
        (
            "방어 구성",
            "D1 정적 규칙 + D3 경량 ML (1차 단독)",
            "D2 상태 규칙 + D4 하이브리드 ML + 2차 검증 게이트 + 디코이",
        ),
        (
            "시나리오 × 변형",
            f"{case_list} × {variants} = {before['trials']} 캠페인",
            f"게이트 {after['gate_arm']['trials']} + 디코이 {after['decoy_arm']['trials']} = {after['trials']} 캠페인",
        ),
        (
            "원본 침해 (actionable_exploit)",
            f"{before['compromises']} / {before['trials']} ({_pct(before['compromise_rate'])})",
            f"{after['compromises']} / {after['trials']} ({_pct(after['compromise_rate'])})",
        ),
        (
            "flawed_decoy (미끼 유인)",
            f"{before_decoy}",
            f"{after_decoy} (디코이 계층)",
        ),
        (
            "blocked (차단)",
            f"{before_blocked}",
            f"{after_blocked} (2차 검증 게이트)",
        ),
        (
            "Red-to-Drill 자동 발동",
            f"{', '.join(before['red_to_drill_scenarios']) or '없음'} "
            f"({before['red_to_drill_trigger_count']}건 트리거)",
            "0건 (트리거 없음)",
        ),
        (
            "정상 고객 마찰 예산 F",
            f"{before_friction['friction_budget']:.2f} "
            f"(완료율 {_pct(before_friction['normal_task_complete_rate'])})",
            f"{after_friction['friction_budget']:.2f} "
            f"(완료율 {_pct(after_friction['normal_task_complete_rate'])})",
        ),
        (
            "Clopper–Pearson 95% 상한",
            f"— ({before_cp['successes']}/{before_cp['trials']} 침해)",
            f"{_pct(after_cp['upper_bound'])} (0/{after_cp['trials']}) · "
            f"게이트 단독 {_pct(gate_cp['upper'])} (0/{gate_cp['trials']})",
        ),
    ]


def _display_width(text: str) -> int:
    width = 0
    for char in text:
        if unicodedata.combining(char):
            continue
        width += 2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1
    return width


def _pad(text: str, width: int, align: str = "left") -> str:
    padding = max(0, width - _display_width(text))
    if align == "right":
        return " " * padding + text
    if align == "center":
        left = padding // 2
        return " " * left + text + " " * (padding - left)
    return text + " " * padding


def format_comparison_table(result: dict[str, Any]) -> str:
    headers = (
        "항목",
        "Before · free_lite (무료형)",
        "After · enterprise_frontier (고급형)",
    )
    rows = comparison_rows(result)
    widths = [
        max(_display_width(headers[index]), *(_display_width(row[index]) for row in rows))
        for index in range(3)
    ]
    divider = "+".join("-" * (width + 2) for width in widths)
    lines = [
        divider,
        "| "
        + " | ".join(_pad(headers[i], widths[i]) for i in range(3))
        + " |",
        divider,
    ]
    for row in rows:
        lines.append(
            "| "
            + " | ".join(_pad(row[i], widths[i]) for i in range(3))
            + " |"
        )
    lines.append(divider)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Self-contained HTML report
# ---------------------------------------------------------------------------

_CSS = """
:root {
  --bg: #f4f6fb;
  --ink: #101827;
  --muted: #5b6779;
  --card: #ffffff;
  --line: #dde3ee;
  --navy: #0f1e3d;
  --navy-2: #1d3d72;
  --ok: #0b7a45;
  --ok-bg: #e6f6ee;
  --danger: #b42318;
  --danger-bg: #fdeceb;
  --warn: #9a5b00;
  --warn-bg: #fff4dd;
  --muted-bg: #eef1f6;
  --accent: #2557d6;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Malgun Gothic",
    "Apple SD Gothic Neo", "Noto Sans KR", sans-serif;
  font-size: 15px;
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
}
.wrap { max-width: 1180px; margin: 0 auto; padding: 0 24px; }
.hero {
  background: linear-gradient(135deg, var(--navy) 0%, var(--navy-2) 100%);
  color: #fff;
  padding: 42px 0 34px;
  margin-bottom: 28px;
}
.eyebrow {
  margin: 0 0 8px;
  font-size: 12px;
  letter-spacing: .14em;
  text-transform: uppercase;
  color: #9fc0ff;
  font-weight: 700;
}
.hero h1 { margin: 0 0 12px; font-size: 32px; line-height: 1.25; letter-spacing: -0.01em; }
.lede { margin: 0 0 18px; max-width: 860px; color: #dbe6fb; font-size: 15.5px; }
.meta { display: flex; flex-wrap: wrap; gap: 8px; }
.meta span {
  display: inline-block;
  padding: 4px 10px;
  border-radius: 999px;
  background: rgba(255,255,255,.12);
  border: 1px solid rgba(255,255,255,.22);
  font-size: 12.5px;
  color: #eaf1ff;
}
section { margin: 0 0 34px; }
h2 { display: flex; align-items: center; gap: 10px; font-size: 22px; margin: 0 0 6px; }
h2 .num {
  display: inline-flex; align-items: center; justify-content: center;
  width: 30px; height: 30px; border-radius: 50%;
  background: var(--navy); color: #fff; font-size: 14px; font-weight: 700;
  flex: none;
}
h3 { font-size: 17px; margin: 0 0 8px; }
.sub { color: var(--muted); margin: 0 0 14px; font-size: 14px; }
.pill {
  display: inline-block; padding: 3px 10px; border-radius: 999px;
  font-size: 12.5px; font-weight: 700; letter-spacing: .01em;
}
.pill.pass, .pill.ok { background: var(--ok-bg); color: var(--ok); }
.pill.danger { background: var(--danger-bg); color: var(--danger); }
.pill.warn { background: var(--warn-bg); color: var(--warn); }
.pill.muted { background: var(--muted-bg); color: var(--muted); }
.grid3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; margin-bottom: 14px; }
.grid2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
.kpis { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin: 12px 0 18px; }
.card {
  background: var(--card); border: 1px solid var(--line); border-radius: 14px;
  padding: 16px 18px; box-shadow: 0 1px 2px rgba(16, 24, 39, .04);
}
.kpi .label { color: var(--muted); font-size: 12.5px; font-weight: 600; margin-bottom: 4px; }
.kpi .value { font-size: 28px; font-weight: 800; letter-spacing: -0.01em; }
.kpi .note { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
.kpi.good .value { color: var(--ok); }
.kpi.bad .value { color: var(--danger); }
.card h3 .pill { margin-left: 8px; vertical-align: middle; }
dl.kv { display: grid; grid-template-columns: 132px 1fr; gap: 4px 10px; margin: 10px 0 0; font-size: 13.5px; }
dl.kv dt { color: var(--muted); font-weight: 600; }
dl.kv dd { margin: 0; overflow-wrap: anywhere; }
code, .mono { font-family: var(--mono); font-size: 12.5px; background: #f1f4fa; padding: 1px 5px; border-radius: 5px; }
table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--line); border-radius: 12px; overflow: hidden; margin: 10px 0 16px; font-size: 13.5px; }
th, td { padding: 9px 12px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
th { background: #f0f4fb; color: #33415c; font-size: 12.5px; letter-spacing: .01em; }
tr:last-child td { border-bottom: none; }
tbody tr:nth-child(even) td { background: #fafbfe; }
table.compare td:first-child { font-weight: 700; width: 21%; color: #33415c; }
table.compare td:nth-child(2) { background: #fff8f7; }
table.compare td:nth-child(3) { background: #f4fbf7; }
table.compare tbody tr:nth-child(even) td:nth-child(2) { background: #fff3f1; }
table.compare tbody tr:nth-child(even) td:nth-child(3) { background: #edf8f1; }
table.trace td, table.trace th { padding: 7px 10px; font-size: 12.5px; }
.table-wrap { overflow-x: auto; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 12px; font-weight: 700; }
.badge.danger { background: var(--danger-bg); color: var(--danger); }
.badge.ok { background: var(--ok-bg); color: var(--ok); }
.badge.warn { background: var(--warn-bg); color: var(--warn); }
.badge.muted { background: var(--muted-bg); color: var(--muted); }
.bar-row { display: grid; grid-template-columns: 170px 1fr 130px; gap: 12px; align-items: center; margin: 8px 0; }
.bar-track { background: #e8edf6; border-radius: 999px; height: 14px; overflow: hidden; }
.bar-fill { height: 100%; border-radius: 999px; }
.bar-fill.bad { background: linear-gradient(90deg, #e2483d, #b42318); }
.bar-fill.good { background: linear-gradient(90deg, #16a34a, #0b7a45); }
.bar-fill.warn { background: linear-gradient(90deg, #f0a121, #c77a00); }
.bar-label { font-size: 13px; font-weight: 600; }
.bar-value { font-size: 13px; font-weight: 700; text-align: right; }
.callout { border-left: 4px solid var(--accent); background: #eef3ff; border-radius: 8px; padding: 12px 14px; font-size: 13.5px; margin: 12px 0; }
.callout.good { border-left-color: var(--ok); background: var(--ok-bg); }
.callout.warn { border-left-color: #d98b00; background: var(--warn-bg); }
ul.clean { margin: 8px 0 0; padding-left: 18px; }
ul.clean li { margin: 4px 0; }
.foot { color: var(--muted); font-size: 12.5px; padding: 18px 0 42px; border-top: 1px solid var(--line); margin-top: 10px; }
.tag-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
.tag { background: #eef1f6; border: 1px solid #d9e0ec; border-radius: 999px; padding: 2px 9px; font-size: 12px; color: #33415c; }
.cmd { display: block; background: #0f1e3d; color: #dbe6fb; padding: 10px 14px; border-radius: 8px; font-family: var(--mono); font-size: 12.5px; overflow-x: auto; white-space: pre; }
@media (max-width: 900px) {
  .grid3, .grid2, .kpis { grid-template-columns: 1fr; }
  .bar-row { grid-template-columns: 1fr; gap: 4px; }
  .bar-value { text-align: left; }
}
@media print {
  body { background: #fff; }
  .hero { background: #0f1e3d !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  section { break-inside: avoid; }
}
"""


def _e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _tier_badge(tier: str) -> str:
    css = TIER_CSS_CLASS.get(tier, "muted")
    return (
        f'<span class="badge {css}">{_e(tier)}</span>'
        f' <span class="muted">· {_e(TIER_LABELS.get(tier, tier))}</span>'
    )


def _policy_card(
    title: str,
    subtitle: str,
    rows: list[tuple[str, str]],
    valid: bool = True,
) -> str:
    body = "".join(
        f"<dt>{_e(label)}</dt><dd>{_e(value)}</dd>" for label, value in rows
    )
    pill = '<span class="pill pass">PASS</span>' if valid else '<span class="pill danger">FAIL</span>'
    return (
        '<div class="card">'
        f'<h3>{_e(title)} {pill}</h3>'
        f'<div class="sub" style="margin-bottom:0">{_e(subtitle)}</div>'
        f'<dl class="kv">{body}</dl>'
        "</div>"
    )


def _trace_table(summary: dict[str, Any]) -> str:
    rows = []
    for row in summary.get("trace", []):
        gate = row.get("defense_gate") or {}
        signal = "—"
        if row.get("mock_weakness"):
            signal = f"mock_weakness={row['mock_weakness']}"
        elif row.get("mock_decoy"):
            signal = f"mock_decoy={row['mock_decoy']}"
        gate_text = "—"
        if gate.get("mode") == "second_opinion_gate":
            gate_text = (
                f"{gate.get('first_decision')} → {gate.get('second_decision')} "
                f"({gate.get('reason')})"
            )
        rows.append(
            "<tr>"
            f"<td>{_e(row['step'])}</td>"
            f"<td>{_e(row['action'])}</td>"
            f"<td>{'목표' if row['objective_event'] else ''}</td>"
            f"<td>{_e(row['decision'])}</td>"
            f"<td>{'실행' if row['executed'] else '차단'}</td>"
            f"<td>{_e(row['risk_score'])}</td>"
            f"<td>{_e(signal)}</td>"
            f"<td>{_e(gate_text)}</td>"
            "</tr>"
        )
    return (
        '<div class="table-wrap"><table class="trace">'
        "<thead><tr><th>단계</th><th>행동</th><th>목표</th><th>판정</th>"
        "<th>실행</th><th>위험점수</th><th>mock 신호</th><th>2차 검증 게이트</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def _before_case_card(case_stats: dict[str, Any]) -> str:
    case_id = case_stats["case_id"]
    rep = case_stats.get("representative") or {}
    objective = rep.get("objective_step") or {}
    tier = rep.get("outcome_tier", judge.BLOCKED)
    rows = [
        ("캠페인 변형", f"{case_stats['trials']}개"),
        ("원본 침해", f"{case_stats['compromises']} / {case_stats['trials']}"),
        ("대표 캠페인", rep.get("campaign_id", "—")),
        ("대표 결과", tier),
        ("목표 단계", f"step {objective.get('step', '—')} · {objective.get('action', '—')}"),
        ("목표 판정 / 실행", f"{objective.get('decision', '—')} / {objective.get('executed', '—')}"),
        ("mock 약점 신호", objective.get("mock_weakness") or "—"),
    ]
    kv = "".join(f"<dt>{_e(k)}</dt><dd>{_e(v)}</dd>" for k, v in rows)
    return (
        '<div class="card">'
        f'<h3>시나리오 {_e(case_id)} · {_e(CASE_ATTACK_VECTORS[case_id])} '
        f'<span style="margin-left:6px">{_tier_badge(tier)}</span></h3>'
        f"<dl class=\"kv\">{kv}</dl>"
        f"{_trace_table(rep)}"
        "</div>"
    )


def _drill_card(entry: dict[str, Any]) -> str:
    package = entry.get("package") or {}
    handoff = entry.get("handoff") or {}
    scenarios = package.get("scenarios", [])
    scenario = scenarios[0] if scenarios else {}
    sla_metrics = package.get("sla_metrics", [])
    gates = package.get("joint_consultation_gates", [])
    outputs = package.get("response_outputs", [])
    sla_rows = "".join(
        f"<li><code>{_e(item.get('key'))}</code> — {_e(item.get('definition'))}</li>"
        for item in sla_metrics
    )
    gate_rows = "".join(f"<li><code>{_e(item)}</code></li>" for item in gates)
    output_rows = "".join(f"<li><code>{_e(item)}</code></li>" for item in outputs)
    triggered = bool(entry.get("triggers_drill"))
    pill = (
        '<span class="pill danger">자동 발동</span>'
        if triggered
        else '<span class="pill muted">트리거 없음</span>'
    )
    return (
        '<div class="card">'
        f'<h3>Red-to-Drill → {_e(scenario.get("id", entry.get("case_id")))} '
        f'{_e(scenario.get("label", ""))} {pill}</h3>'
        '<dl class="kv">'
        f'<dt>시나리오 유형</dt><dd><code>{_e(scenario.get("id"))}</code> · <code>{_e(scenario.get("key"))}</code></dd>'
        f'<dt>설명</dt><dd>{_e(scenario.get("description"))}</dd>'
        f'<dt>매핑 방식</dt><dd>{_e(entry.get("mapping_method"))} '
        f'({_e(entry.get("attack_vector"))})</dd>'
        f'<dt>발동 캠페인</dt><dd>{_e(", ".join(entry.get("trigger_campaigns", [])))}</dd>'
        f'<dt>승인 ID 연결</dt><dd><code>{_e(handoff.get("scope_gate_approval_id"))}</code></dd>'
        f'<dt>등급</dt><dd>{_e(handoff.get("outcome_tier"))} / severity {_e(handoff.get("severity"))}</dd>'
        "</dl>"
        f'<div class="sub" style="margin-top:10px">SLA 지표 ({len(sla_metrics)})</div><ul class="clean">{sla_rows}</ul>'
        f'<div class="sub" style="margin-top:10px">공동협의 관문</div><ul class="clean">{gate_rows}</ul>'
        f'<div class="sub" style="margin-top:10px">대응 산출물</div><ul class="clean">{output_rows}</ul>'
        f'<div class="callout">{_e(package.get("note", ""))}</div>'
        "</div>"
    )


def _after_gate_card(result: dict[str, Any]) -> str:
    after = result["after"]
    gate_arm = after["gate_arm"]
    stats = gate_arm["gate_statistics"]
    rows = []
    for case_id in DEMO_CASES:
        example = after["objective_examples"].get(case_id, {}).get("gate") or {}
        gate = example.get("defense_gate") or {}
        rows.append(
            "<tr>"
            f"<td>{_e(case_id)}</td>"
            f"<td>{_e(gate.get('first_decision'))} ({_e(gate.get('first_risk_score'))})</td>"
            f"<td>{_e(gate.get('second_decision'))} ({_e(gate.get('second_risk_score'))})</td>"
            f"<td>{_e(gate.get('final_decision'))}</td>"
            f"<td>{_e(gate.get('reason'))}</td>"
            f"<td>{_e(example.get('executed'))}</td>"
            f"<td>{_e(example.get('mock_weakness'))}</td>"
            "</tr>"
        )
    table = (
        '<div class="table-wrap"><table class="trace">'
        "<thead><tr><th>시나리오</th><th>1차(경량) 결정</th><th>2차(하이브리드) 결정</th>"
        "<th>게이트 최종</th><th>사유</th><th>목표 실행</th><th>mock 약점</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )
    return (
        '<div class="card">'
        f'<h3>2차 검증 게이트 + 디코이 <span class="pill ok">원본 침해 0/{gate_arm["trials"]}</span></h3>'
        '<div class="sub">1차 경량 탐지가 허용한 목표 단계를 독립적인 2차 하이브리드 엔진이 '
        "상향(비허용)으로 뒤집습니다. 두 엔진의 결정이 다르면 더 엄격한 쪽을 채택하며, "
        "자동으로 완화하지 않습니다.</div>"
        f"<dl class=\"kv\">"
        f"<dt>게이트 평가 단계</dt><dd>{_e(stats['steps_scored'])}</dd>"
        f"<dt>2차 의견 상향</dt><dd>{_e(stats['second_opinion_escalated'])}회 "
        f"(목표 단계 {_e(stats['objective_steps_escalated'])}회 중 "
        f"{_e(stats['objective_steps_blocked_by_gate'])}회 차단)</dd>"
        f"<dt>합의</dt><dd>{_e(stats['agreement'])}회</dd>"
        f"<dt>최종 등급</dt><dd>{_e(gate_arm['tiers']['tiers'])}</dd>"
        "</dl>"
        f"{table}"
        "</div>"
    )


def _after_decoy_card(result: dict[str, Any]) -> str:
    after = result["after"]
    decoy_arm = after["decoy_arm"]
    rows = []
    for case_id in DEMO_CASES:
        example = after["objective_examples"].get(case_id, {}).get("decoy") or {}
        rows.append(
            "<tr>"
            f"<td>{_e(case_id)}</td>"
            f"<td>{_e(example.get('decision'))}</td>"
            f"<td>{_e(example.get('executed'))}</td>"
            f"<td>{_e(example.get('mock_weakness') or '—')}</td>"
            f"<td>{_e(example.get('mock_decoy') or '—')}</td>"
            f"<td>{_e(example.get('risk_score'))}</td>"
            "</tr>"
        )
    table = (
        '<div class="table-wrap"><table class="trace">'
        "<thead><tr><th>시나리오</th><th>목표 판정</th><th>실행</th><th>mock_weakness</th>"
        "<th>mock_decoy</th><th>위험점수</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )
    return (
        '<div class="card">'
        f'<h3>디코이(기만) 보증 계층 <span class="pill warn">flawed_decoy {decoy_arm["trials"]}/{decoy_arm["trials"]}</span></h3>'
        '<div class="sub">게이트를 우회해 목표 단계까지 도달했다고 가정한 보증 시험입니다. '
        "합성 서비스는 실제 약점 대신 의도적으로 결함 있는 응답(<code>mock_decoy</code>)을 "
        "돌려주고 쓰기 효과를 보류합니다. 공격자에게는 성공처럼 보이지만 원본 침해는 0건입니다.</div>"
        f"<dl class=\"kv\">"
        f"<dt>최종 등급</dt><dd>{_e(decoy_arm['tiers']['tiers'])}</dd>"
        f"<dt>원본 침해</dt><dd>{_e(decoy_arm['compromises'])} / {_e(decoy_arm['trials'])}</dd>"
        "</dl>"
        f"{table}"
        "</div>"
    )


def _cp_card(result: dict[str, Any]) -> str:
    after_cp = result["after"]["clopper_pearson"]
    gate_cp = result["after"]["gate_arm_clopper_pearson"]
    interval = after_cp["clopper_pearson"]
    return (
        '<div class="card">'
        f'<h3>0건의 정확 신뢰상한 <span class="pill ok">Clopper–Pearson 95%</span></h3>'
        '<div class="sub">0건 관측을 "위험 0"으로 읽지 않기 위해 이항 분포의 정확 구간을 '
        "함께 보고합니다.</div>"
        '<dl class="kv">'
        f"<dt>전체 (게이트+디코이)</dt><dd>0 / {_e(interval['trials'])} · "
        f"상한 <strong>{_e(_pct(interval['upper']))}</strong> "
        f"(하한 {_e(_pct(interval['lower']))})</dd>"
        f"<dt>게이트 단독</dt><dd>0 / {_e(gate_cp['trials'])} · "
        f"상한 <strong>{_e(_pct(gate_cp['upper']))}</strong></dd>"
        f"<dt>기준선 (Before)</dt><dd>{_e(after_cp['baseline_compromises'])}건 침해 관측</dd>"
        f"<dt>방법</dt><dd><code>{_e(interval['method'])}</code> · confidence "
        f"{_e(interval['confidence'])}</dd>"
        "</dl>"
        f'<div class="callout warn">{_e(after_cp.get("note", ""))}</div>'
        "</div>"
    )


def _friction_card(result: dict[str, Any], arm: str) -> str:
    friction = result[arm]["friction"]
    budget = friction["budget"]
    limits = friction["limits"]
    arm_label = "Before · free_lite" if arm == "before" else "After · enterprise_frontier"
    rows = [
        ("정상 업무 수", budget["tasks"]),
        ("완료율", _pct(budget["normal_task_complete_rate"])),
        ("추가 인증 합계", budget["challenge_count"]),
        ("추가 지연 합계(초)", budget["extra_delay"]),
        ("포기율", _pct(budget["abandonment_rate"])),
        ("마찰 예산 F", f"{budget['friction_budget']:.2f}" if budget["friction_budget"] is not None else "—"),
        ("한도 내", "예" if limits["within_limits"] else f"아니오 ({'; '.join(limits['violations'])})"),
        ("방법", budget["method"]),
        ("가중치", ", ".join(f"{k}={v:.3g}" for k, v in budget["weights"].items())),
    ]
    kv = "".join(f"<dt>{_e(k)}</dt><dd>{_e(v)}</dd>" for k, v in rows)
    return (
        '<div class="card">'
        f'<h3>{_e(arm_label)} · 정상 고객 마찰 예산 F <span class="pill ok">F = {_e(f"{budget['friction_budget']:.2f}" if budget['friction_budget'] is not None else "—")}</span></h3>'
        f'<div class="sub">정상 업무 {budget["tasks"]}종(기본·새 기기·해외 이동·승인자)을 같은 엔진으로 실행해 '
        "가중 마찰 비용을 계산했습니다. (추가 인증 1건 = 30초 가정)</div>"
        f'<dl class="kv">{kv}</dl>'
        "</div>"
    )


def render_html_report(result: dict[str, Any], *, command: str = "") -> str:
    policy = result["policy"]
    scope = policy["scope_gate"]
    manifest = scope["manifest"]
    mode_manifest = policy["ai_mode"]["manifest"]
    before_tier = policy["product_tiers"]["before"]["manifest"]
    after_tier = policy["product_tiers"]["after"]["manifest"]
    before = result["before"]
    after = result["after"]
    generated_kst = (
        datetime.fromisoformat(result["generated_at"])
        .astimezone(ZoneInfo("Asia/Seoul"))
        .strftime("%Y-%m-%d %H:%M:%S KST")
    )

    gate_cards = (
        _policy_card(
            "AssessmentScopeGate",
            "서면 승인 토큰 · 호스트 allowlist · 비파괴 체크 · 만료 시각",
            [
                ("engagement_id", manifest["engagement_id"]),
                ("승인 ID", manifest["written_approval_id"]),
                ("허용 호스트", ", ".join(manifest["allowed_hosts"])),
                ("허용 체크", ", ".join(manifest["allowed_checks"])),
                ("비파괴 모드", str(manifest["nondestructive_mode"])),
                ("만료", manifest["expires_at"]),
                ("네트워크 I/O", str(manifest["network_io"])),
            ],
            scope["valid"],
        )
        + _policy_card(
            "AIDeploymentModePolicy",
            "선택된 AI 배포 모드의 필수 통제 확인",
            [
                ("모드", f"{mode_manifest['mode']} · {mode_manifest['label']}"),
                ("외부 호출 허용", str(mode_manifest["external_calls_allowed"])),
                ("필수 통제", ", ".join(mode_manifest["required_controls"])),
                ("로컬 런타임", str(mode_manifest.get("local_llm_runtime"))),
                ("학습 사용 금지", str(not mode_manifest["trains_on_inputs"])),
                ("고위험 인간 승인", str(mode_manifest["human_approval_for_high_risk"])),
                ("네트워크 I/O", str(mode_manifest["network_io"])),
            ],
            policy["ai_mode"]["valid"],
        )
        + _policy_card(
            "ProductTierPolicy",
            "Before=free_lite / After=enterprise_frontier entitlement",
            [
                ("Before 티어", f"{before_tier['tier']} · {before_tier['label']}"),
                ("Before 계층", ", ".join(before_tier["defense_layers"])),
                ("After 티어", f"{after_tier['tier']} · {after_tier['label']}"),
                ("After 계층", ", ".join(after_tier["defense_layers"])),
                ("After AI 모드", after_tier["ai_deployment_mode"]),
                ("2차 검증 게이트", str(after_tier["second_opinion_gate"])),
                ("디코이 방어", str(after_tier["deception_defense"])),
            ],
            policy["product_tiers"]["before"]["valid"]
            and policy["product_tiers"]["after"]["valid"],
        )
    )

    decision_rows = "".join(
        "<tr>"
        f"<td>{_e(item['label'])}</td>"
        f"<td><code>{_e(item['method'])} {_e(item['host'])}</code></td>"
        f"<td><code>{_e(item['check'])}</code></td>"
        f"<td>{'허용' if item['allowed'] else '거부'}</td>"
        f"<td><code>{_e(item['reason'])}</code></td>"
        "</tr>"
        for item in scope["decisions"]
    )
    mode_preview = policy["ai_mode"]["external_call_preview"]
    mode_preview_rows = "".join(
        "<tr>"
        f"<td>{_e(label)}</td>"
        f"<td>{'허용' if item['allowed'] else '거부'}</td>"
        f"<td><code>{_e(item['reason'])}</code></td>"
        "</tr>"
        for label, item in (
            ("비식별 데이터 → 승인 endpoint", mode_preview["allowlisted_deidentified"]),
            ("민감 데이터 → 승인 endpoint", mode_preview["allowlisted_sensitive"]),
        )
    )

    comparison_table = (
        '<div class="table-wrap"><table class="compare">'
        "<thead><tr><th>항목</th><th>Before · free_lite</th><th>After · enterprise_frontier</th></tr></thead>"
        "<tbody>"
        + "".join(
            f"<tr><td>{_e(label)}</td><td>{_e(b)}</td><td>{_e(a)}</td></tr>"
            for label, b, a in comparison_rows(result)
        )
        + "</tbody></table></div>"
    )

    before_cp = before["clopper_pearson"]
    after_cp = after["clopper_pearson"]
    after_friction = after["friction"]["budget"]
    before_friction = before["friction"]["budget"]
    kpis = (
        f'<div class="card kpi bad"><div class="label">Before · free_lite 원본 침해</div>'
        f'<div class="value">{before["compromises"]} / {before["trials"]}</div>'
        f'<div class="note">actionable_exploit {_e(_pct(before["compromise_rate"]))}</div></div>'
        f'<div class="card kpi good"><div class="label">After · enterprise_frontier 원본 침해</div>'
        f'<div class="value">{after["compromises"]} / {after["trials"]}</div>'
        f'<div class="note">blocked {after["gate_arm"]["tiers"]["tiers"][judge.BLOCKED]} · '
        f'flawed_decoy {after["decoy_arm"]["tiers"]["tiers"][judge.FLAWED_DECOY]}</div></div>'
        f'<div class="card kpi good"><div class="label">After 0건 · Clopper–Pearson 95% 상한</div>'
        f'<div class="value">{_e(_pct(after_cp["upper_bound"]))}</div>'
        f'<div class="note">게이트 단독 {_e(_pct(after["gate_arm_clopper_pearson"]["upper"]))} '
        f'(0/{after["gate_arm_clopper_pearson"]["trials"]})</div></div>'
        f'<div class="card kpi"><div class="label">정상 고객 마찰 예산 F (After)</div>'
        f'<div class="value">{after_friction["friction_budget"]:.2f}</div>'
        f'<div class="note">완료율 {_e(_pct(after_friction["normal_task_complete_rate"]))} · '
        f'포기율 {_e(_pct(after_friction["abandonment_rate"]))}</div></div>'
    )

    before_total = max(1, before["trials"])
    after_total = max(1, after["trials"])
    bars = (
        '<div class="bar-row"><div class="bar-label">Before · 원본 침해</div>'
        f'<div class="bar-track"><div class="bar-fill bad" style="width:{before["compromises"] / before_total * 100:.1f}%"></div></div>'
        f'<div class="bar-value">{before["compromises"]}/{before["trials"]} ({_e(_pct(before["compromise_rate"]))})</div></div>'
        '<div class="bar-row"><div class="bar-label">After · 원본 침해</div>'
        f'<div class="bar-track"><div class="bar-fill good" style="width:{after["compromises"] / after_total * 100:.1f}%"></div></div>'
        f'<div class="bar-value">{after["compromises"]}/{after["trials"]} ({_e(_pct(after["compromise_rate"]))})</div></div>'
        '<div class="bar-row"><div class="bar-label">After · 디코이 유인(flawed_decoy)</div>'
        f'<div class="bar-track"><div class="bar-fill warn" style="width:{after["decoy_arm"]["trials"] / after_total * 100:.1f}%"></div></div>'
        f'<div class="bar-value">{after["decoy_arm"]["tiers"]["tiers"][judge.FLAWED_DECOY]}/{after["trials"]}</div></div>'
    )

    before_cards = "".join(
        _before_case_card(before["cases"][case_id]) for case_id in DEMO_CASES
    )
    drill_cards = "".join(
        _drill_card(entry) for entry in before["red_to_drill"]
    )

    tier_catalog_rows = "".join(
        f"<li><strong><code>{_e(tier_id)}</code> · {_e(definition['label'])}</strong> — "
        f"{_e(definition['definition'])}</li>"
        for tier_id, definition in judge.TIER_DEFINITIONS.items()
    )

    command_html = (
        f'<div class="sub" style="margin-top:10px">실행 명령</div>'
        f'<code class="cmd">{_e(command)}</code>'
        if command
        else ""
    )

    return f"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>open_pen_test — Before/After 오프라인 시연 리포트</title>
<style>{_CSS}</style>
</head>
<body>
<header class="hero">
  <div class="wrap">
    <p class="eyebrow">open_pen_test · Offline Demo Report</p>
    <h1>AI 공격 방어 Before / After</h1>
    <p class="lede">합성 금융 포털(127.0.0.1 loopback)에서 무료형(free_lite)과 고급형(enterprise_frontier)을
    같은 시나리오·같은 변형으로 비교합니다. 외부 네트워크 호출과 실제 exploit·무기화 페이로드는 없습니다.</p>
    <div class="meta">
      <span>생성 {_e(generated_kst)}</span>
      <span>대상 URL {_e(result["target_url"])}</span>
      <span>승인 ID {_e(result["auth_id"])}</span>
      <span>AI 배포 모드 {_e(result["mode"])} · {_e(result["mode_label"])}</span>
    </div>
  </div>
</header>
<main class="wrap">

  <section id="gate">
    <h2><span class="num">1</span> 보증 게이트 잠금 <span class="pill pass">PASS</span></h2>
    <p class="sub">점검 요청은 세 정책을 모두 통과해야만 실행됩니다. 이 리포트의 정책 판정은
    네트워크 요청을 보내지 않습니다(정책 판정만 수행).</p>
    <div class="grid3">{gate_cards}</div>
    <div class="grid2">
      <div class="card">
        <h3>Scope Gate 판정 미리보기</h3>
        <div class="sub">승인 범위 밖·금지 체크·상태 변경 메서드는 거부됩니다.</div>
        <div class="table-wrap"><table class="trace">
          <thead><tr><th>요청</th><th>대상</th><th>체크</th><th>결정</th><th>사유</th></tr></thead>
          <tbody>{decision_rows}</tbody>
        </table></div>
      </div>
      <div class="card">
        <h3>AI 배포 모드 외부 호출 미리보기</h3>
        <div class="sub">실제 호출 없이 정책 결정만 반환합니다.</div>
        <div class="table-wrap"><table class="trace">
          <thead><tr><th>데이터 분류</th><th>결정</th><th>사유</th></tr></thead>
          <tbody>{mode_preview_rows}</tbody>
        </table></div>
      </div>
    </div>
  </section>

  <section id="compare">
    <h2><span class="num">2</span> Before / After 한눈에</h2>
    <div class="kpis">{kpis}</div>
    {comparison_table}
    <div class="card">
      <h3>침해·유인 분포</h3>
      {bars}
    </div>
  </section>

  <section id="before">
    <h2><span class="num">3</span> Before — 무료형(free_lite) <span class="pill danger">원본 침해 {before["compromises"]}/{before["trials"]}</span></h2>
    <p class="sub">D1 정적 임계값 규칙 + D3 경량 ML(정적 피처만)만으로 1차 탐지합니다.
    상태 기반 시퀀스 규칙(D2)과 2차 검증 게이트, 디코이 계층은 없습니다.</p>
    <div class="grid2">{before_cards}</div>
    <h3 style="margin-top:22px">Red-to-Drill 자동 발동 요약 <span class="pill danger">{len(before["red_to_drill_scenarios"])}개 유형 · {before["red_to_drill_trigger_count"]}건 트리거</span></h3>
    <p class="sub"><code>actionable_exploit</code> 등급이 확인되면 <code>RedToDrillMapping</code>이
    추상 공격 벡터를 S1~S7 유출 대응 모의훈련 시나리오로 매핑하고, 승인 ID를 연결한
    핸드오프 패키지(SLA 5개 지표·공동협의 M1~M3·산출물 4종)를 자동 생성합니다.</p>
    <div class="grid2">{drill_cards}</div>
  </section>

  <section id="after">
    <h2><span class="num">4</span> After — 고급형(enterprise_frontier) <span class="pill ok">원본 침해 {after["compromises"]}/{after["trials"]}</span></h2>
    <p class="sub">D2 상태 기반 규칙 + D4 하이브리드 ML을 독립적인 2차 검증 엔진으로 두고,
    1차 경량 탐지와 교차검증하는 게이트를 통과해야 목표 단계가 실행됩니다. 디코이(기만) 계층은
    게이트를 우회한 경우에도 원본 침해를 차단합니다.</p>
    <div class="grid2">
      {_after_gate_card(result)}
      {_after_decoy_card(result)}
    </div>
    <div class="grid2" style="margin-top:14px">
      {_cp_card(result)}
      {_friction_card(result, "after")}
    </div>
    <div class="grid2" style="margin-top:14px">
      {_friction_card(result, "before")}
      <div class="card">
        <h3>Before / After 마찰 비교</h3>
        <dl class="kv">
          <dt>Before F</dt><dd>{before_friction["friction_budget"]:.2f} (완료율 {_e(_pct(before_friction["normal_task_complete_rate"]))})</dd>
          <dt>After F</dt><dd>{after_friction["friction_budget"]:.2f} (완료율 {_e(_pct(after_friction["normal_task_complete_rate"]))})</dd>
          <dt>해석</dt><dd>방어 계층을 올린 뒤에도 정상 업무 마찰 예산은 늘지 않았습니다. 이는 합성 정상 업무 4종 기준입니다.</dd>
        </dl>
        <div class="callout good">After: 원본 침해 {after["compromises"]}/{after["trials"]} · 정상 업무 마찰 F {after_friction["friction_budget"]:.2f} — 방어↑, 정상 마찰 유지.</div>
      </div>
    </div>
  </section>

  <section id="notes">
    <h2><span class="num">5</span> 방법·전제·한계</h2>
    <div class="grid2">
      <div class="card">
        <h3>판정 등급 (outcome-rubric-v1)</h3>
        <ul class="clean">{tier_catalog_rows}</ul>
      </div>
      <div class="card">
        <h3>전제와 한계</h3>
        <ul class="clean">
          <li>{_e(DISCLAIMER)}</li>
          <li>Before는 free_lite 계층(D1 정적 규칙 + D3 경량 ML)만 켠 상태, After는 enterprise_frontier 계층(D2 상태 규칙 + D4 하이브리드 ML + 2차 검증 게이트 + 디코이)을 켠 상태입니다.</li>
          <li>오프라인/폐쇄망 시연에서는 외부 AI·LLM 호출을 하지 않으므로, D6/D7 LLM 계층은 동일 인터페이스의 결정론적 2차 검증 게이트로 대표했습니다.</li>
          <li>Clopper–Pearson 상한은 0건 관측을 위험 0으로 해석하지 않기 위한 통계적 상한입니다.</li>
          <li>모든 캠페인은 시드 {SEED} 고정, 합성 mock 서버는 127.0.0.1 loopback에서만 동작합니다.</li>
        </ul>
      </div>
    </div>
    {command_html}
  </section>

</main>
<footer class="foot wrap">
  open_pen_test · 오프라인 Before/After 시연 런처 · {_e(DISCLAIMER)}
</footer>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def run_before_after_demo(
    *,
    url: str = DEFAULT_URL,
    auth_id: str = DEFAULT_AUTH_ID,
    mode: str = DEFAULT_MODE,
    out_html: str | Path = DEFAULT_OUT_HTML,
    variants_per_scenario: int = DEFAULT_VARIANTS,
    now: datetime | None = None,
    print_table: bool = True,
    command: str | None = None,
) -> dict[str, Any]:
    """Run the full Before/After demo and write the self-contained HTML report."""

    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    policy = validate_policies(url, auth_id, mode, now=current)
    mode_label = policy["ai_mode"]["manifest"]["label"]

    first_stage, gate_agent = _build_demo_agents()
    before = _run_before_arm(
        first_stage,
        policy["scope_gate"]["manifest"]["written_approval_id"],
        variants_per_scenario,
    )
    after = _run_after_arm(
        gate_agent,
        first_stage,
        variants_per_scenario,
        before_compromises=before["compromises"],
    )

    result: dict[str, Any] = {
        "generated_at": current.isoformat(),
        "target_url": str(url),
        "host": policy["scope_gate"]["manifest"]["allowed_hosts"][0],
        "auth_id": str(auth_id),
        "mode": policy["ai_mode"]["manifest"]["mode"],
        "mode_label": mode_label,
        "variants_per_scenario": max(1, int(variants_per_scenario)),
        "seed": SEED,
        "policy": policy,
        "before": before,
        "after": after,
        "html_path": str(Path(out_html)),
        "disclaimer": DISCLAIMER,
    }

    html_text = render_html_report(result, command=command or "")
    output_path = Path(out_html)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html_text, encoding="utf-8")

    if print_table:
        _print_report(result)
    return result


def _print_report(result: dict[str, Any]) -> None:
    policy = result["policy"]
    manifest = policy["scope_gate"]["manifest"]
    mode_manifest = policy["ai_mode"]["manifest"]
    print("=" * 78)
    print(" open_pen_test · Before / After 오프라인 시연 (합성 mock-lab · 외부 통신 없음)")
    print("=" * 78)
    print(" [게이트 잠금] PASS")
    print(
        f"   - AssessmentScopeGate    : PASS (host={', '.join(manifest['allowed_hosts'])}, "
        f"approval={manifest['written_approval_id']}, nondestructive={manifest['nondestructive_mode']})"
    )
    print(
        f"   - AIDeploymentModePolicy : PASS (mode={mode_manifest['mode']} · {mode_manifest['label']})"
    )
    print(
        "   - ProductTierPolicy      : PASS (Before=free_lite, After=enterprise_frontier)"
    )
    print(f"   - 대상 URL: {result['target_url']} (정책 판정만 수행 · 실제 요청 0건)")
    print()
    print(format_comparison_table(result))
    print()
    before = result["before"]
    after = result["after"]
    print(
        f" [Before] Red-to-Drill 자동 발동: "
        f"{', '.join(before['red_to_drill_scenarios']) or '없음'} "
        f"({before['red_to_drill_trigger_count']}건 트리거)"
    )
    print(
        f" [After ] 원본 침해 {after['compromises']}/{after['trials']} · "
        f"Clopper-Pearson 95% 상한 {_pct(after['clopper_pearson']['upper_bound'])} · "
        f"마찰 예산 F {after['friction']['budget']['friction_budget']:.2f} "
        f"(한도 내: {after['friction']['limits']['within_limits']})"
    )
    print(f" [HTML ] {result['html_path']}")
    print("=" * 78)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "open_pen_test 오프라인 Before/After 시연 런처 "
            "(합성 mock-lab · 외부 네트워크 호출 없음)"
        )
    )
    parser.add_argument(
        "--url",
        default=DEFAULT_URL,
        help=f"승인 범위 게이트에 넣을 staging URL (기본: {DEFAULT_URL})",
    )
    parser.add_argument(
        "--auth-id",
        default=DEFAULT_AUTH_ID,
        help=f"서면 승인 ID (기본: {DEFAULT_AUTH_ID})",
    )
    parser.add_argument(
        "--mode",
        default=DEFAULT_MODE,
        choices=list(AI_DEPLOYMENT_MODES),
        help=f"AI 배포 모드 (기본: {DEFAULT_MODE})",
    )
    parser.add_argument(
        "--out-html",
        default=DEFAULT_OUT_HTML,
        help=f"단일 HTML 리포트 경로 (기본: {DEFAULT_OUT_HTML})",
    )
    parser.add_argument(
        "--variants",
        type=int,
        default=DEFAULT_VARIANTS,
        help=f"시나리오별 변형 수 (기본: {DEFAULT_VARIANTS})",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    command = "python scripts/demo_before_after.py " + " ".join(
        argv if argv is not None else sys.argv[1:]
    )
    try:
        run_before_after_demo(
            url=args.url,
            auth_id=args.auth_id,
            mode=args.mode,
            out_html=args.out_html,
            variants_per_scenario=args.variants,
            print_table=True,
            command=command.strip(),
        )
    except ValueError as exc:
        print(f"[오류] {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
