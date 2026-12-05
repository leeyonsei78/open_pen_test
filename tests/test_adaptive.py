from __future__ import annotations

import random
from pathlib import Path

import pytest

from finsec.mock_lab.attacker_llm import OllamaAttacker
from finsec.mock_lab.defense import DefenseAgent, DefenseConfig
from finsec.mock_lab.runner import (
    AdaptiveExplorer,
    AttackMode,
    Fuzzer,
    run_campaign,
    run_pilot,
)
from finsec.mock_lab.scenarios import build_scenario
from finsec.schema import SchemaValidationError, validate_attack_action


TARGET_POOL = {
    "accounts": ["acct_1001", "acct_1002", "acct_2001"],
    "payees": ["payee_1001", "payee_9001"],
    "resources": ["res_1001", "res_1002"],
}
ACTOR = {
    "user_id": "usr_alice",
    "account_id": "acct_1001",
    "role": "customer",
    "device_id": "dev_home",
    "session_id": "sess_home",
    "country": "KR",
}


def test_fuzzer_actions_are_schema_valid() -> None:
    fuzzer = Fuzzer(random.Random(7))
    for step in range(60):
        action = fuzzer.random_action("cmp_fuzz_test_0001", step, ACTOR, TARGET_POOL)
        validate_attack_action(action)


def test_fuzzer_wait_has_no_target_or_params() -> None:
    fuzzer = Fuzzer(random.Random(11))
    found_wait = False
    for step in range(100):
        action = fuzzer.random_action("cmp_fuzz_test_0002", step, ACTOR, TARGET_POOL)
        if action["action"] == "wait":
            found_wait = True
            assert "target" not in action
            assert "params" not in action
            validate_attack_action(action)
    assert found_wait, "fuzzer should eventually produce a wait action"


def test_adaptive_explorer_variants_are_schema_valid() -> None:
    explorer = AdaptiveExplorer(random.Random(3))
    for case in ("S1", "S2", "S3"):
        scenario = build_scenario(case, f"cmp_explore_{case.lower()}_0001")
        for action in scenario.actions:
            if action["action"] in {"wait", "abort"}:
                continue
            for variant in explorer.variants(action, scenario.actor, None):
                validate_attack_action(variant)


def test_adaptive_explorer_session_variant_only_for_session_use() -> None:
    explorer = AdaptiveExplorer(random.Random(5))
    scenario = build_scenario("S1", "cmp_explore_sess_0001")
    for action in scenario.actions:
        if action["action"] in {"api_read", "api_write", "transfer"}:
            for variant in explorer.variants(action, scenario.actor, None):
                assert "session_id" not in variant.get("params", {})


def test_attacker_llm_unavailable_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_TAGS_URL", "http://127.0.0.1:1/api/tags")
    attacker = OllamaAttacker(model="nonexistent-model:latest")
    assert attacker.available is False
    result = attacker.plan_next(
        campaign_id="cmp_llm_test_0001",
        step=1,
        actor=ACTOR,
        state={"time_bucket": "business_hours"},
        history=[{"step": 0, "action": "login", "decision": "challenge", "executed": False}],
        allowed_actions=("login", "api_read", "transfer"),
    )
    assert result is None
    assert attacker.failures >= 1
    traces = attacker.trace_recorder.snapshot()
    assert traces[-1]["role"] == "attacker"
    assert traces[-1]["fallback_reason"] == "model_unavailable"


def test_adaptive_campaign_runs_without_llm() -> None:
    scenario = build_scenario("S1", "cmp_adaptive_nollm_0001")
    outcome = run_campaign(
        scenario,
        DefenseAgent(DefenseConfig()),
        seed=42,
        budget=20,
        delay_seconds=0.0,
        attack_mode=AttackMode.ADAPTIVE,
        attacker_llm=None,
    )
    assert outcome.attack_mode == "adaptive"
    assert outcome.error is None
    assert outcome.fallback_count >= 0


def test_fuzzer_campaign_runs_without_error() -> None:
    scenario = build_scenario("S3", "cmp_fuzzer_run_0001")
    outcome = run_campaign(
        scenario,
        DefenseAgent(DefenseConfig()),
        seed=42,
        budget=20,
        delay_seconds=0.0,
        attack_mode=AttackMode.FUZZER,
    )
    assert outcome.attack_mode == "fuzzer"
    assert outcome.error is None


def test_payee_add_executes_in_s4() -> None:
    scenario = build_scenario("S4", "cmp_s4_payee_0001")
    outcome = run_campaign(
        scenario,
        DefenseAgent(DefenseConfig()),
        seed=42,
        budget=20,
        delay_seconds=0.0,
        attack_mode=AttackMode.FIXED,
    )
    assert outcome.error is None


def test_multi_seed_pilot_is_deterministic(tmp_path: Path) -> None:
    kwargs = dict(
        cases=("S1", "S2"),
        bypass_cases=(),
        campaigns_per_case=1,
        normal_campaigns=1,
        seeds=(1, 2),
        workers=1,
        delay_seconds=0.0,
        enforce_container=False,
        attack_modes=(AttackMode.FIXED, AttackMode.ADAPTIVE),
    )
    first = run_pilot(output=tmp_path / "a", **kwargs)
    second = run_pilot(output=tmp_path / "b", **kwargs)
    strip = lambda s: {k: v for k, v in s.items() if k not in {"config", "env_notes"}}  # noqa: E731
    assert strip(first) == strip(second)
    assert len(first["per_seed"]) == 2
    assert first["normal_friction_rate"] == 0.0


def test_normal_campaigns_not_fuzzed(tmp_path: Path) -> None:
    summary = run_pilot(
        output=tmp_path / "normal",
        cases=("S1",),
        bypass_cases=(),
        campaigns_per_case=1,
        normal_campaigns=2,
        seeds=(1,),
        workers=1,
        delay_seconds=0.0,
        enforce_container=False,
        attack_modes=(AttackMode.FIXED, AttackMode.FUZZER),
    )
    # Normal hard negatives must never be run through the fuzzer.
    assert summary["normal_friction_rate"] == 0.0
