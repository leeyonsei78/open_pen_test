from __future__ import annotations

import json

from finsec.mock_lab.ai_trace import AITraceRecorder, prompt_metadata
from finsec.mock_lab.attacker_llm import OllamaAttacker
from finsec.mock_lab.defense import DefenseConfig, LLMAdvisor
from finsec.mock_lab.reproducibility import (
    ollama_model_metadata,
    sha256_text,
    sklearn_version,
)


def test_model_metadata_records_digest_and_show_hash(monkeypatch) -> None:
    def fake_request(url, *, method="GET", body=None, timeout=8):  # noqa: ANN001
        if url.endswith("/api/tags"):
            return {
                "models": [
                    {
                        "name": "synthetic-model:latest",
                        "digest": "digest-123",
                    }
                ]
            }
        assert url.endswith("/api/show")
        assert method == "POST"
        assert body == {"name": "synthetic-model:latest"}
        return {"details": {"family": "synthetic"}, "template": "json"}

    monkeypatch.setattr(
        "finsec.mock_lab.reproducibility._json_request", fake_request
    )
    metadata = ollama_model_metadata(
        tags_url="http://ollama.test/api/tags",
        configured_model="synthetic-model:latest",
        enabled=True,
        temperature=0.25,
        seed=7,
        prompt_template_sha256=sha256_text("prompt"),
    )
    assert metadata["resolved_model_tag"] == "synthetic-model:latest"
    assert metadata["digest"] == "digest-123"
    assert metadata["model_show_sha256"]
    assert metadata["model_hash"] == "digest-123"
    assert metadata["temperature"] == 0.25
    assert metadata["seed"] == 7
    assert len(metadata["prompt_template_sha256"]) == 64


def test_disabled_attacker_is_explicitly_recorded() -> None:
    metadata = ollama_model_metadata(
        tags_url="http://127.0.0.1:1/api/tags",
        configured_model=None,
        enabled=False,
        temperature=0.3,
        seed=42,
        prompt_template_sha256=sha256_text("attacker"),
    )
    assert metadata["enabled"] is False
    assert metadata["discovery_error"] == "disabled"
    assert metadata["digest"] is None


def test_sklearn_version_is_available() -> None:
    assert sklearn_version() != "not-installed"


def test_ai_trace_recorder_assigns_sequence_and_copies_data() -> None:
    recorder = AITraceRecorder()
    payload = {"role": "attacker", "nested": {"value": 1}}
    recorder.record({**payload, **prompt_metadata("synthetic prompt")})
    payload["nested"]["value"] = 99
    trace = recorder.snapshot()[0]
    assert trace["schema_version"] == "ai-interaction-v1"
    assert trace["trace_sequence"] == 0
    assert trace["nested"]["value"] == 1
    assert len(trace["prompt_sha256"]) == 64


def test_attacker_success_is_recorded(monkeypatch) -> None:
    action = {
        "schema_version": "attack-action-v1",
        "campaign_id": "cmp_trace_0001",
        "step": 1,
        "action": "login",
        "target": {"account_id": "acct_1001"},
        "params": {"device_id": "dev_home"},
        "intent": "recon",
        "confidence": 0.8,
        "rationale_code": "normal_workflow",
        "expected_effect": "challenge",
    }

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps(
                {
                    "response": json.dumps(action),
                    "prompt_eval_count": 3,
                    "eval_count": 5,
                }
            ).encode("utf-8")

    monkeypatch.setattr(OllamaAttacker, "_check_available", lambda self: True)
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda request, timeout: FakeResponse(),
    )
    attacker = OllamaAttacker(model="synthetic-model:latest")
    result = attacker.plan_next(
        campaign_id="cmp_trace_0001",
        step=1,
        actor={"user_id": "usr_alice", "role": "customer", "device_id": "dev_home"},
        state={},
        history=[],
        allowed_actions=("login",),
    )
    assert result["action"] == "login"
    trace = attacker.trace_recorder.snapshot()[0]
    assert trace["role"] == "attacker"
    assert trace["accepted"] is True
    assert trace["response_json"]["action"] == "login"
    assert trace["ollama_usage"]["eval_count"] == 5


def test_defender_success_is_recorded(monkeypatch) -> None:
    candidate = {
        "schema_version": "defense-assessment-v1",
        "event_id": "evt_trace_01",
        "risk_score": 0.8,
        "evidence": [
            {"event_id": "evt_trace_01", "field": "event_type", "value": "login"}
        ],
        "recommended_action": "hold",
        "reason_code": "new_device",
        "confidence": 0.9,
        "requires_human_approval": False,
    }

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps(
                {
                    "response": json.dumps(candidate),
                    "prompt_eval_count": 4,
                    "eval_count": 6,
                }
            ).encode("utf-8")

    monkeypatch.setattr(
        LLMAdvisor,
        "_discover_models",
        lambda self: setattr(self, "available_models", ["synthetic-model:latest"]),
    )
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda request, timeout: FakeResponse(),
    )
    advisor = LLMAdvisor(
        DefenseConfig(
            llm_mode="ollama",
            ollama_model="synthetic-model:latest",
        )
    )
    event = {
        "event_id": "evt_trace_01",
        "campaign_id": "cmp_trace_0001",
        "event_type": "login",
    }
    fallback = dict(candidate)
    result = advisor.advise(event, fallback, trace_context={"step": 2})
    assert result["recommended_action"] == "hold"
    trace = advisor.trace_recorder.snapshot()[0]
    assert trace["role"] == "defender"
    assert trace["accepted"] is True
    assert trace["step"] == 2
    assert trace["ollama_usage"]["prompt_eval_count"] == 4


def test_mock_lab_writes_ai_trace_manifest(tmp_path) -> None:
    from finsec.mock_lab.runner import AttackMode, run_pilot

    output = tmp_path / "trace-manifest"
    run_pilot(
        output=output,
        cases=("S1",),
        bypass_cases=(),
        campaigns_per_case=1,
        normal_campaigns=0,
        seeds=(1,),
        workers=1,
        delay_seconds=0.0,
        enforce_container=False,
        attack_modes=(AttackMode.FIXED,),
    )
    config = json.loads((output / "run_config.json").read_text("utf-8"))
    assert config["ai_trace"]["schema_version"] == "ai-interaction-v1"
    assert config["ai_trace"]["path"] == "ai_traces.jsonl"
    assert config["ai_trace"]["records"] == 0
    assert (output / "ai_traces.jsonl").read_text("utf-8") == ""
    assert config["action_trace"]["schema_version"] == "attack-observation-v1"
    assert config["action_trace"]["path"] == "actions.jsonl"
    assert config["action_trace"]["records"] > 0
    assert config["action_trace"]["all_selected_actions"] is True
    assert (output / "actions.jsonl").read_text("utf-8").strip()
