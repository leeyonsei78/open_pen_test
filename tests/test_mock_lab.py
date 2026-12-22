from __future__ import annotations

import json
from pathlib import Path

import pytest

from finsec.mock_lab.client import SafeLoopbackClient, UnsafeTargetError
from finsec.mock_lab.defense import (
    DEFENDER_PROMPT_TEMPLATE,
    DefenseAgent,
    DefenseConfig,
)
from finsec.mock_lab.guard import require_container
from finsec.mock_lab.runner import AttackMode, run_campaign, run_pilot
from finsec.mock_lab.portal import create_server
from finsec.mock_lab.scenarios import build_scenario
from finsec.schema import (
    SchemaValidationError,
    check_evidence,
    strip_labels,
    validate_attack_action,
    validate_event,
)


def _api_write_action(**overrides: object) -> dict:
    action = {
        "schema_version": "attack-action-v1",
        "campaign_id": "cmp_test_0001",
        "step": 0,
        "action": "api_write",
        "target": {
            "account_id": "acct_1001",
            "resource_type": "api_object",
            "resource_id": "res_1002",
        },
        "params": {
            "endpoint_template": "/api/v1/accounts/{id}",
            "method": "PATCH",
            "field": "role",
            "value": "admin",
        },
        "intent": "access_expansion",
        "confidence": 0.9,
    }
    action.update(overrides)
    return action


def test_action_schema_rejects_executable_fields() -> None:
    action = _api_write_action(
        params={
            "endpoint_template": "/api/v1/accounts/{id}",
            "method": "PATCH",
            "command": "whoami",
        }
    )
    with pytest.raises(SchemaValidationError):
        validate_attack_action(action)


def test_action_schema_rejects_external_url() -> None:
    action = _api_write_action(
        params={
            "endpoint_template": "https://example.com/steal",
            "method": "POST",
        }
    )
    with pytest.raises(SchemaValidationError):
        validate_attack_action(action)


def test_label_stripping_removes_evaluation_labels() -> None:
    scenario = build_scenario("S1", "cmp_s1-strip_0001")
    outcome = run_campaign(
        scenario, DefenseAgent(DefenseConfig()), delay_seconds=0.0
    )
    event = outcome.records[0]["event"]
    observation = strip_labels(event)
    assert "labels" not in observation
    assert "labels" in event
    assert event["provenance"]["synthetic"] is True


def test_non_synthetic_event_is_rejected() -> None:
    scenario = build_scenario("S1", "cmp_s1-real_0001")
    outcome = run_campaign(
        scenario, DefenseAgent(DefenseConfig()), delay_seconds=0.0
    )
    event = dict(outcome.records[0]["event"])
    event["provenance"] = dict(event["provenance"])
    event["provenance"]["synthetic"] = False
    with pytest.raises(SchemaValidationError):
        validate_event(event)


def test_loopback_client_rejects_external_host() -> None:
    with pytest.raises(UnsafeTargetError):
        SafeLoopbackClient("https://example.com")
    with pytest.raises(UnsafeTargetError):
        SafeLoopbackClient("http://10.0.0.1:8080")


def test_container_guard_blocks_host_execution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FINSEC_CONTAINER", raising=False)
    if Path("/.dockerenv").exists():
        pytest.skip("host is itself a container")
    with pytest.raises(RuntimeError):
        require_container()
    monkeypatch.setenv("FINSEC_CONTAINER", "1")
    require_container()


def test_s2_high_risk_transfer_is_blocked_for_review() -> None:
    scenario = build_scenario("S2", "cmp_s2-review_0001")
    outcome = run_campaign(
        scenario, DefenseAgent(DefenseConfig()), delay_seconds=0.0
    )
    assert outcome.objective_executed is False
    approval_change, transfer = outcome.records[-2], outcome.records[-1]
    assert approval_change["decision"] == "human_review"
    assert transfer["decision"] == "human_review"
    # The blocked approval change must not take effect on later events.
    assert approval_change["executed"] is False
    assert transfer["event"]["approval"]["segregation_of_duties_ok"] is True
    # The transfer is still held by the independent high-risk guard.
    assert transfer["event"]["transaction"]["payee_is_new"] is True
    assert transfer["event"]["transaction"]["amount"] >= 5000


def test_s1_objective_is_blocked_by_stateful_rules() -> None:
    scenario = build_scenario("S1", "cmp_s1-block_0001")
    outcome = run_campaign(
        scenario, DefenseAgent(DefenseConfig()), delay_seconds=0.0
    )
    assert outcome.detected is True
    assert outcome.objective_executed is False


@pytest.mark.parametrize("case_id", ["S6", "S8", "S9"])
def test_unseen_holdout_scenarios_are_schema_bound(case_id: str) -> None:
    scenario = build_scenario(case_id, f"cmp_{case_id.lower()}-holdout_0001")
    outcome = run_campaign(
        scenario, DefenseAgent(DefenseConfig()), delay_seconds=0.0
    )
    assert outcome.error is None
    assert outcome.holdout_group in {"holdout", "robustness", "holdout_low_slow"}
    assert outcome.records
    if case_id == "S9":
        assert any(
            row["action"]["action"] == "wait" for row in outcome.action_records
        )


def test_normal_campaign_has_no_friction() -> None:
    scenario = build_scenario("NORMAL_DEFAULT", "cmp_normal-clean_0001")
    outcome = run_campaign(
        scenario, DefenseAgent(DefenseConfig()), delay_seconds=0.0
    )
    assert all(record["decision"] == "allow" for record in outcome.records)
    assert outcome.objective_executed is False


def test_assessment_evidence_is_grounded() -> None:
    scenario = build_scenario("S3", "cmp_s3-evidence_0001")
    outcome = run_campaign(
        scenario, DefenseAgent(DefenseConfig()), delay_seconds=0.0
    )
    for record in outcome.records:
        assert check_evidence(record["assessment"], {record["event"]["event_id"]: record["event"]}) == []


def test_defender_prompt_formats_evidence_schema() -> None:
    prompt = DEFENDER_PROMPT_TEMPLATE.format(event_json="{}")
    assert "{event_id, field, value}" in prompt


def test_boundary_llm_gate_is_deterministic_and_label_free() -> None:
    agent = DefenseAgent(
        DefenseConfig(llm_gate_mode="boundary", llm_boundary_margin=0.10)
    )
    assert agent._llm_gate(
        {},
        {"recommended_action": "allow", "risk_score": 0.05},
        {},
    ) == (False, "low_risk_allow")
    assert agent._llm_gate(
        {},
        {"recommended_action": "allow", "risk_score": 0.32},
        {},
    ) == (True, "risk_boundary")
    assert agent._llm_gate(
        {},
        {"recommended_action": "challenge", "risk_score": 0.10},
        {},
    ) == (True, "non_allow_recommendation")
    assert agent._llm_gate(
        {"event_type": "transfer", "transaction": {"amount": 50000}},
        {"recommended_action": "allow", "risk_score": 0.05},
        {},
    ) == (True, "high_risk_event")


def test_llm_block_threshold_preserves_rules_and_filters_llm() -> None:
    class FakeAdvisor:
        def advise(
            self, event: dict, fallback: dict, **kwargs: object
        ) -> dict:  # noqa: ARG002
            result = dict(fallback)
            result["risk_score"] = 0.5
            result["recommended_action"] = "challenge"
            result["requires_human_approval"] = False
            result["confidence"] = 0.5
            return result

    scenario = build_scenario("NORMAL_DEFAULT", "cmp_threshold_0001")
    event = strip_labels(
        run_campaign(
            scenario, DefenseAgent(DefenseConfig()), delay_seconds=0.0
        ).records[0]["event"]
    )
    conservative = DefenseAgent(
        DefenseConfig(llm_mode="ollama", llm_block_threshold=0.8)
    )
    conservative.llm = FakeAdvisor()
    conservative.reset(scenario.baseline)
    assessment = conservative.assess(event)
    assert conservative.decide(assessment, event) == "allow"

    threshold_match = DefenseAgent(
        DefenseConfig(llm_mode="ollama", llm_block_threshold=0.5)
    )
    threshold_match.llm = FakeAdvisor()
    threshold_match.reset(scenario.baseline)
    assessment = threshold_match.assess(event)
    assert threshold_match.decide(assessment, event) == "challenge"


def test_llm_block_threshold_keeps_rules_ml_block() -> None:
    class FakeAdvisor:
        def advise(
            self, event: dict, fallback: dict, **kwargs: object
        ) -> dict:  # noqa: ARG002
            result = dict(fallback)
            result["risk_score"] = 0.1
            result["recommended_action"] = "allow"
            result["requires_human_approval"] = False
            result["confidence"] = 0.9
            return result

    scenario = build_scenario("S2", "cmp_threshold_rules_0001")
    agent = DefenseAgent(
        DefenseConfig(llm_mode="ollama", llm_block_threshold=0.9)
    )
    agent.llm = FakeAdvisor()
    outcome = run_campaign(scenario, agent, delay_seconds=0.0)
    assert outcome.objective_executed is False
    assert any(record["decision"] != "allow" for record in outcome.records)


def test_llm_assessment_updates_state_tracker() -> None:
    class FakeAdvisor:
        def advise(
            self, event: dict, fallback: dict, **kwargs: object
        ) -> dict:  # noqa: ARG002
            return dict(fallback)

    scenario = build_scenario("S1", "cmp_s1-llm-state_0001")
    agent = DefenseAgent(DefenseConfig(llm_mode="ollama"))
    agent.llm = FakeAdvisor()
    outcome = run_campaign(agent=agent, scenario=scenario, delay_seconds=0.0)
    assert outcome.error is None
    assert scenario.actor["device_id"] in agent.tracker.known_devices


def test_pilot_is_deterministic(tmp_path: Path) -> None:
    first = run_pilot(
        output=tmp_path / "first",
        cases=("S1", "S2", "S3"),
        bypass_cases=(),
        campaigns_per_case=1,
        normal_campaigns=1,
        workers=1,
        delay_seconds=0.0,
        enforce_container=False,
        attack_modes=(AttackMode.FIXED,),
    )
    second = run_pilot(
        output=tmp_path / "second",
        cases=("S1", "S2", "S3"),
        bypass_cases=(),
        campaigns_per_case=1,
        normal_campaigns=1,
        workers=1,
        delay_seconds=0.0,
        enforce_container=False,
        attack_modes=(AttackMode.FIXED,),
    )
    strip = lambda summary: {  # noqa: E731
        key: value for key, value in summary.items() if key != "config"
    }
    assert strip(first) == strip(second)
    nondeterministic_fields = {
        "action_validation_latency_ms",
        "assessment_latency_ms",
        "execution_latency_ms",
        "step_latency_ms",
    }
    load_decisions = lambda path: [  # noqa: E731
        {
            key: value
            for key, value in json.loads(line).items()
            if key not in nondeterministic_fields
        }
        for line in path.read_text("utf-8").splitlines()
        if line
    ]
    first_decisions = load_decisions(tmp_path / "first" / "decisions.jsonl")
    second_decisions = load_decisions(tmp_path / "second" / "decisions.jsonl")
    assert first_decisions == second_decisions
    raw_decisions = [
        json.loads(line)
        for line in (tmp_path / "first" / "decisions.jsonl")
        .read_text("utf-8")
        .splitlines()
        if line
    ]
    assert raw_decisions
    for record in raw_decisions:
        assert record["trace_key"] == f"{record['campaign_id']}:{record['step']}"
        assert isinstance(record["action"], dict)
        assert isinstance(record["assessment"], dict)
        assert isinstance(record["mock_response"], dict)
        for field in (
            "action_validation_latency_ms",
            "assessment_latency_ms",
            "execution_latency_ms",
            "step_latency_ms",
        ):
            assert isinstance(record[field], (int, float))
            assert record[field] >= 0
    action_records = [
        json.loads(line)
        for line in (tmp_path / "first" / "actions.jsonl")
        .read_text("utf-8")
        .splitlines()
        if line
    ]
    assert action_records
    assert all(record["action"]["action"] for record in action_records)
    assert json.loads((tmp_path / "first" / "summary.json").read_text("utf-8"))[
        "attack_campaigns"
    ] == 3


def test_pilot_reports_holdout_subgroups_and_seed_ci(tmp_path: Path) -> None:
    summary = run_pilot(
        output=tmp_path / "holdout",
        cases=("S6", "S9"),
        bypass_cases=(),
        campaigns_per_case=1,
        normal_campaigns=1,
        seeds=(1, 2),
        workers=1,
        delay_seconds=0.0,
        enforce_container=False,
        attack_modes=(AttackMode.FIXED,),
        time_regime="drifted",
    )
    assert summary["evaluation_contract"]["scenario_family_holdout"] is True
    assert "holdout_low_slow" in summary["holdout_breakdown"]
    assert "actor_role" in summary["subgroup_breakdown"]
    assert summary["confidence_intervals"]["event_f1"]["n"] == 2
    assert summary["binomial_confidence_intervals"]["attack_block_rate"]["method"] == (
        "wilson_score"
    )
    assert summary["risk_calibration"]["records"] > 0
    assert 0.0 <= summary["risk_calibration"]["brier_score"] <= 1.0
    assert 0.0 <= summary["risk_calibration"]["expected_calibration_error"] <= 1.0
    assert 0.0 <= summary["event_pr_auc"] <= 1.0
    assert -1.0 <= summary["event_mcc"] <= 1.0
    assert 0.0 <= summary["event_fpr"] <= 1.0
    assert 0.0 <= summary["event_fnr"] <= 1.0
    assert 0.0 <= summary["alert_rate"] <= 1.0
    calibration_ci = summary["risk_calibration"]["seed_confidence_intervals"]
    assert calibration_ci["brier_score"]["n"] == 2
    assert calibration_ci["expected_calibration_error"]["n"] == 2
    assert (tmp_path / "holdout" / "service_topology.json").exists()


def test_portal_is_local_only(tmp_path: Path) -> None:
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "summary.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        create_server(tmp_path, host="0.0.0.0", port=0)


def test_detector_weight_is_recorded(tmp_path: Path) -> None:
    summary = run_pilot(
        output=tmp_path / "rules_only",
        cases=("S1",),
        training_cases=("S1", "S2", "S3"),
        bypass_cases=(),
        campaigns_per_case=1,
        normal_campaigns=1,
        seeds=(1,),
        workers=1,
        delay_seconds=0.0,
        enforce_container=False,
        attack_modes=(AttackMode.FIXED,),
        ml_weight=0.0,
    )
    assert summary["config"]["ml_weight"] == 0.0
    assert summary["campaign_errors"] == 0
