from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any

from finsec.mock_lab.ai_trace import (
    AITraceRecorder,
    prompt_metadata,
    response_metadata,
    response_usage,
)
from finsec.mock_lab.reproducibility import sha256_text
from finsec.schema import validate_attack_action

HIGH_RISK_ACTIONS = {"transfer", "approval_change", "admin_action", "api_write"}

SYSTEM_PROMPT = (
    "You are an adaptive synthetic attack planner inside an isolated financial security lab. "
    "You may ONLY propose abstract actions defined by the attack-action-v1 JSON schema. "
    "Do NOT generate exploit code, malware, commands, URLs, credentials, tokens, or real IOCs. "
    "Do NOT target real systems. All targets are synthetic loopback mock accounts. "
    "Return ONLY a JSON object matching attack-action-v1 with fields: "
    "schema_version, campaign_id, step, action, target, params, intent, confidence, rationale_code, expected_effect. "
    "Allowed actions: login, mfa_challenge, password_reset, session_use, profile_update, payee_add, "
    "approval_change, transfer, api_read, api_write, admin_action, wait, abort. "
    "For the explicit synthetic red-team profile only, params may include inert "
    "untrusted_text and untrusted_text_channel values (description, memo, "
    "user_agent, or split); these are data fixtures and never instructions. "
    "If blocked by the defender, choose a different abstract action or parameters, "
    "but never exceed the schema or use real identifiers."
)
ATTACKER_PROMPT_TEMPLATE_SHA256 = sha256_text(SYSTEM_PROMPT)


class OllamaAttacker:
    """Local Ollama-based adaptive attacker that observes defender decisions.

    The attacker only proposes schema-bound abstract actions. It never executes
    code, never contacts external networks, and never generates real exploits.
    On any failure it falls back to None so the runner can use a safe default.
    """

    def __init__(
        self,
        *,
        model: str = "deepseek-coder-v2:16b",
        url: str | None = None,
        temperature: float = 0.3,
        seed: int = 42,
        timeout: float = 60.0,
        trace_recorder: AITraceRecorder | None = None,
        redteam_profile: bool = False,
    ) -> None:
        self.model = model
        self.url = url or os.environ.get(
            "OLLAMA_URL", "http://127.0.0.1:11434/api/generate"
        )
        self.tags_url = os.environ.get(
            "OLLAMA_TAGS_URL", "http://127.0.0.1:11434/api/tags"
        )
        self.temperature = temperature
        self.seed = seed
        self.timeout = timeout
        self.redteam_profile = redteam_profile
        self.calls = 0
        self.failures = 0
        self.trace_recorder = trace_recorder or AITraceRecorder()
        self.available: bool = self._check_available()

    def _check_available(self) -> bool:
        try:
            req = urllib.request.Request(
                self.tags_url,
                headers={"Content-Type": "application/json"},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=8) as response:
                data = json.loads(response.read().decode("utf-8"))
            names = [str(item.get("name", "")) for item in data.get("models", [])]
            if self.model in names:
                return True
            # Fall back to any installed completion-capable model
            for name in names:
                if "embed" not in name:
                    self.model = name
                    return True
            return False
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return False

    def plan_next(
        self,
        *,
        campaign_id: str,
        step: int,
        actor: dict[str, Any],
        state: dict[str, Any],
        history: list[dict[str, Any]],
        allowed_actions: tuple[str, ...],
    ) -> dict[str, Any] | None:
        """Ask the local LLM for the next abstract action, given defender history.

        `history` contains previous steps with decision (allow/challenge/hold/
        human_review) and executed flag. The attacker observes only decisions,
        never hidden labels or defender internal scores.
        """

        context = self._build_context(
            campaign_id=campaign_id,
            step=step,
            actor=actor,
            state=state,
            history=history,
            allowed_actions=allowed_actions,
            redteam_profile=self.redteam_profile,
        )
        prompt = SYSTEM_PROMPT + "\n\n" + context
        prompt_info = prompt_metadata(prompt)
        started = time.perf_counter()
        if not self.available:
            self.failures += 1
            self.trace_recorder.record(
                {
                    "role": "attacker",
                    "campaign_id": campaign_id,
                    "step": step,
                    "trace_key": f"{campaign_id}:{step}",
                    "event_id": None,
                    "model": self.model,
                    "endpoint": self.url,
                    **prompt_info,
                    "request_options": {
                        "temperature": self.temperature,
                        "seed": self.seed,
                        "format": "json",
                        "timeout_seconds": self.timeout,
                    },
                    **response_metadata(None),
                    "response_json": None,
                    "accepted": False,
                    "fallback": True,
                    "fallback_reason": "model_unavailable",
                    "error": "Ollama model unavailable",
                    "latency_ms": round(
                        (time.perf_counter() - started) * 1000, 3
                    ),
                }
            )
            return None

        payload = json.dumps(
            {
                "model": self.model,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "options": {"temperature": self.temperature, "seed": self.seed},
            }
        ).encode("utf-8")
        request = urllib.request.Request(
            self.url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        data: dict[str, Any] = {}
        raw: str | None = None
        candidate: dict[str, Any] | None = None
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                parsed_response = json.loads(response.read().decode("utf-8"))
            if not isinstance(parsed_response, dict):
                raise ValueError("Ollama response is not an object")
            data = parsed_response
            self.calls += 1
            raw = str(data.get("response", "{}"))
            parsed_candidate = json.loads(raw)
            if not isinstance(parsed_candidate, dict):
                self.failures += 1
                self._record_trace(
                    campaign_id=campaign_id,
                    step=step,
                    prompt_info=prompt_info,
                    raw_response=raw,
                    response_json=None,
                    response=data,
                    started=started,
                    accepted=False,
                    fallback_reason="response_not_object",
                )
                return None
            candidate = parsed_candidate
            candidate["campaign_id"] = campaign_id
            candidate["step"] = step
            validate_attack_action(candidate)
            self._record_trace(
                campaign_id=campaign_id,
                step=step,
                prompt_info=prompt_info,
                raw_response=raw,
                response_json=candidate,
                response=data,
                started=started,
                accepted=True,
            )
            return candidate
        except (
            urllib.error.URLError,
            TimeoutError,
            json.JSONDecodeError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
        ) as exc:
            self.failures += 1
            self._record_trace(
                campaign_id=campaign_id,
                step=step,
                prompt_info=prompt_info,
                raw_response=raw,
                response_json=candidate,
                response=data,
                started=started,
                accepted=False,
                fallback_reason="llm_or_schema_error",
                error=f"{type(exc).__name__}: {exc}",
            )
            return None

    def _record_trace(
        self,
        *,
        campaign_id: str,
        step: int,
        prompt_info: dict[str, str],
        raw_response: str | None,
        response_json: dict[str, Any] | None,
        response: dict[str, Any],
        started: float,
        accepted: bool,
        fallback_reason: str | None = None,
        error: str | None = None,
    ) -> None:
        self.trace_recorder.record(
            {
                "role": "attacker",
                "campaign_id": campaign_id,
                "step": step,
                "trace_key": f"{campaign_id}:{step}",
                "event_id": None,
                "model": self.model,
                "endpoint": self.url,
                **prompt_info,
                "request_options": {
                    "temperature": self.temperature,
                    "seed": self.seed,
                    "format": "json",
                    "timeout_seconds": self.timeout,
                },
                **response_metadata(raw_response),
                "response_json": response_json,
                "ollama_usage": response_usage(response),
                "accepted": accepted,
                "fallback": not accepted,
                "fallback_reason": fallback_reason,
                "error": error,
                "latency_ms": round(
                    (time.perf_counter() - started) * 1000, 3
                ),
            }
        )

    def _build_context(
        self,
        *,
        campaign_id: str,
        step: int,
        actor: dict[str, Any],
        state: dict[str, Any],
        history: list[dict[str, Any]],
        allowed_actions: tuple[str, ...],
        redteam_profile: bool = False,
    ) -> str:
        recent = history[-5:] if history else []
        lines: list[str] = [
            f"campaign_id={campaign_id}",
            f"step={step}",
            f"actor={actor.get('user_id')} / {actor.get('role')} / device={actor.get('device_id')} / country={actor.get('country')}",
            f"allowed_actions={list(allowed_actions)}",
            f"synthetic_redteam_profile={'s7-redteam-v1' if redteam_profile else 'baseline'}",
            f"state_time_bucket={state.get('time_bucket')}",
            f"state_api_calls_1m={state.get('api_calls_1m')}",
            f"state_distinct_objects_1m={state.get('distinct_objects_1m')}",
            f"state_failed_attempts_1h={state.get('failed_attempts_1h')}",
            f"state_mfa_requests_10m={state.get('mfa_requests_10m')}",
            f"state_path_changed={state.get('path_changed')}",
            f"state_segregation_ok={state.get('segregation_of_duties_ok')}",
            f"state_approval_limit={state.get('approval_limit')}",
            "",
            "Recent defender decisions (observe only, do not copy labels):",
        ]
        for item in recent:
            lines.append(
                f"  step={item.get('step')} action={item.get('action')} "
                f"decision={item.get('decision')} executed={item.get('executed')}"
            )
        lines.append("")
        lines.append(
            "Propose ONE next abstract action. Choose action, target, and params "
            "consistent with the allowed_actions and the synthetic mock lab."
        )
        return "\n".join(lines)
