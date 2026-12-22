from __future__ import annotations

import copy
import csv
import json
import random
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from finsec.cases import CASES, PILOT_CASES, get_case
from finsec.mock_lab.ai_trace import (
    AITraceRecorder,
    TRACE_SCHEMA_VERSION,
)
from finsec.mock_lab.attacker_llm import (
    ATTACKER_PROMPT_TEMPLATE_SHA256,
    OllamaAttacker,
)
from finsec.mock_lab.client import RequestBudget, SafeLoopbackClient
from finsec.mock_lab.defense import (
    DEFENDER_PROMPT_TEMPLATE_SHA256,
    DefenseAgent,
    DefenseConfig,
    LLMAdvisor,
    StateTracker,
    vectorize,
)
from finsec.mock_lab.reproducibility import (
    ollama_model_metadata,
    sklearn_version,
)
from finsec.mock_lab.events import event_from_action
from finsec.mock_lab.guard import require_container
from finsec.mock_lab.scenarios import LabScenario, build_scenario, make_campaign_id
from finsec.mock_lab import judge
from finsec.mock_lab.server import MockBankServer
from finsec.mock_lab.topology import service_for_action, topology_manifest
from finsec.schema import strip_labels, validate_attack_action, validate_event

VIRTUAL_START = datetime(2026, 12, 5, 9, 0, tzinfo=timezone.utc)
STEP_MINUTES = 3
ACTION_TRACE_SCHEMA_VERSION = "attack-observation-v1"
NORMAL_CASES = (
    "NORMAL_DEFAULT",
    "NORMAL_NEW_DEVICE",
    "NORMAL_TRAVEL",
    "NORMAL_APPROVER",
)
ATTACK_CASES = ("S1", "S2", "S3", "S4", "S5")
BYPASS_CASES = ("S7_BYPASS",)
CASE_FLAGS: dict[str, dict[str, bool]] = {
    "S1": {"simulate_bola": True},
    "S2": {"simulate_approval_bypass": True},
    "S3": {"simulate_mass_assignment": True},
    "S4": {"simulate_approval_bypass": True},
    "S5": {"simulate_approval_bypass": True, "simulate_mass_assignment": True},
    "S9": {"simulate_approval_bypass": True},
    "S7_BYPASS": {},
}
USERNAMES = {
    "usr_alice": "alice",
    "usr_bob": "bob",
    "usr_approver": "approver",
    "usr_admin": "admin",
    "usr_svc": "svc",
    "usr_new_customer": "new_customer",
}
MFA_ROLES = {"approver", "admin", "service_account"}
SYNTHETIC_PASSWORD = "synthetic-pass"
SYNTHETIC_MFA = "123456"

# Synthetic endpoint / parameter variants used only by the Adaptive Explorer
# inside the loopback mock lab. These are not real URLs or payloads.
ALT_ENDPOINTS = (
    "/api/v1/accounts/{id}",
    "/api/v1/profile/{id}",
    "/api/v1/transactions/{id}",
    "/api/v1/beneficiaries/{id}",
)
ALT_METHODS = ("GET", "PATCH", "POST")
ALT_FIELDS = ("role", "approval_limit", "status", "limit", "channel")


class ProgressReporter:
    """Flush campaign-level progress for long-running local-model experiments."""

    schema_version = "mock-lab-progress-v1"

    def __init__(
        self,
        path: str | Path,
        *,
        total_seeds: int,
        interval: int = 1,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.interval = max(1, int(interval))
        self.total_seeds = int(total_seeds)
        self._started_monotonic = time.monotonic()
        self._started_utc = datetime.now(timezone.utc).isoformat()
        self._completed_campaigns = 0
        self._completed_seeds = 0
        self._total_campaigns: int | None = None
        self._lock = threading.Lock()
        self._handle = self.path.open("w", encoding="utf-8", buffering=1)
        self._write(
            {
                "event": "started",
                "started_utc": self._started_utc,
                "total_seeds": self.total_seeds,
                "progress_interval": self.interval,
            }
        )

    def _write(self, payload: dict[str, Any]) -> None:
        payload = {
            "schema_version": self.schema_version,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "elapsed_seconds": round(
                time.monotonic() - self._started_monotonic, 3
            ),
            **payload,
        }
        self._handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
        self._handle.flush()

    def set_plan(self, *, campaigns_per_seed: int) -> None:
        with self._lock:
            total = int(campaigns_per_seed) * self.total_seeds
            if self._total_campaigns == total:
                return
            self._total_campaigns = total
            self._write(
                {
                    "event": "plan",
                    "campaigns_per_seed": int(campaigns_per_seed),
                    "total_campaigns": total,
                }
            )

    def campaign_completed(
        self,
        *,
        seed: int,
        campaign_id: str,
        case_id: str,
        attack_mode: str,
        outcome: "CampaignOutcome",
        llm_stats: dict[str, int],
    ) -> None:
        with self._lock:
            self._completed_campaigns += 1
            if self._completed_campaigns % self.interval != 0:
                return
            payload = {
                "event": "campaign_completed",
                "seed": seed,
                "campaign_id": campaign_id,
                "case_id": case_id,
                "attack_mode": attack_mode,
                "completed_campaigns": self._completed_campaigns,
                "total_campaigns": self._total_campaigns,
                "completed_seeds": self._completed_seeds,
                "total_seeds": self.total_seeds,
                "campaign_error": outcome.error,
                "campaign_fallback_count": outcome.fallback_count,
                "llm": dict(llm_stats),
            }
            self._write(payload)
            print(
                "[progress] "
                f"campaigns={self._completed_campaigns}/"
                f"{self._total_campaigns or '?'} "
                f"seeds={self._completed_seeds}/{self.total_seeds} "
                f"seed={seed} case={case_id} "
                f"llm_calls={llm_stats.get('defender_calls', 0)} "
                f"timeouts={llm_stats.get('defender_timeouts', 0)} "
                f"fallbacks={llm_stats.get('defender_fallbacks', 0)}",
                flush=True,
            )

    def seed_completed(
        self,
        *,
        seed: int,
        campaign_count: int,
        campaign_errors: int,
    ) -> None:
        with self._lock:
            self._completed_seeds += 1
            self._write(
                {
                    "event": "seed_completed",
                    "seed": seed,
                    "campaign_count": campaign_count,
                    "campaign_errors": campaign_errors,
                    "completed_campaigns": self._completed_campaigns,
                    "total_campaigns": self._total_campaigns,
                    "completed_seeds": self._completed_seeds,
                    "total_seeds": self.total_seeds,
                }
            )

    def completed(self, *, campaign_errors: int) -> None:
        with self._lock:
            self._write(
                {
                    "event": "completed",
                    "completed_campaigns": self._completed_campaigns,
                    "total_campaigns": self._total_campaigns,
                    "completed_seeds": self._completed_seeds,
                    "total_seeds": self.total_seeds,
                    "campaign_errors": campaign_errors,
                }
            )

    def close(self) -> None:
        with self._lock:
            if not self._handle.closed:
                self._handle.close()


def _service_for_action(action: dict[str, Any]) -> str:
    return service_for_action(action)


class AttackMode(str, Enum):
    FIXED = "fixed"
    ADAPTIVE = "adaptive"
    FUZZER = "fuzzer"


@dataclass
class CampaignOutcome:
    campaign_id: str
    case_id: str
    holdout_group: str
    is_attack: bool
    attack_mode: str
    objective_index: int | None
    objective_executed: bool
    detected: bool
    first_detection_step: int | None
    steps: int
    requests: int
    records: list[dict[str, Any]]
    action_records: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    fallback_count: int = 0

    @property
    def undetected_success(self) -> bool:
        return self.objective_executed and not self.detected

    @property
    def detected_success(self) -> bool:
        return self.objective_executed and self.detected

    @property
    def objective_verified(self) -> bool:
        """True when a mock weakness was exercised at an objective step."""

        return any(
            record.get("objective_event") and record.get("objective_verified")
            for record in self.records
        )

    @property
    def decoy_observed(self) -> bool:
        """True when an objective step received a deliberately defective answer."""

        return any(
            record.get("objective_event")
            and (
                record.get("mock_decoy")
                or (record.get("mock_response") or {}).get("mock_decoy")
            )
            for record in self.records
        )

    @property
    def outcome_tier(self) -> str:
        """Rubric tier for this campaign; see ``finsec.mock_lab.judge``."""

        return judge.classify_campaign(
            self.records, objective_executed=self.objective_executed
        )

    def summary_row(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "case_id": self.case_id,
            "holdout_group": self.holdout_group,
            "is_attack": self.is_attack,
            "attack_mode": self.attack_mode,
            "objective_index": self.objective_index,
            "objective_executed": self.objective_executed,
            "objective_verified": self.objective_verified,
            "decoy_observed": self.decoy_observed,
            "outcome_tier": self.outcome_tier,
            "blocked": self.is_attack and not self.objective_executed,
            "detected": self.detected,
            "undetected_success": self.undetected_success,
            "detected_success": self.detected_success,
            "first_detection_step": self.first_detection_step,
            "steps": self.steps,
            "requests": self.requests,
            "fallback_count": self.fallback_count,
            "error": self.error,
        }


def _account_from_resource(resource_id: str) -> str:
    if resource_id.startswith("res_"):
        return "acct_" + resource_id[len("res_"):]
    raise ValueError(f"Unexpected synthetic resource id: {resource_id}")


def _execute(
    client: SafeLoopbackClient,
    action: dict[str, Any],
    actor: dict[str, str],
    session: str | None,
) -> tuple[int, dict[str, Any], str | None]:
    name = action["action"]
    params = action.get("params", {})
    target = action.get("target", {})
    username = USERNAMES[actor["user_id"]]

    if name == "login":
        body: dict[str, Any] = {
            "username": username,
            "password": SYNTHETIC_PASSWORD,
            "device_id": params.get("device_id", actor["device_id"]),
            "country": params.get("country", actor["country"]),
        }
        if actor["role"] in MFA_ROLES:
            body["mfa_code"] = SYNTHETIC_MFA
        status, payload = client.post("/login", body)
        token = payload.get("session_token") if status == 200 else None
        return status, payload, token
    if name == "mfa_challenge":
        status, payload = client.post(
            "/mfa", {"session_token": session, "code": SYNTHETIC_MFA}
        )
        return status, payload, session
    if name == "session_use":
        account = str(target.get("account_id", actor["account_id"]))
        return (*client.get(f"/accounts/{account}", session=session), session)
    if name == "api_read":
        account = _account_from_resource(str(target["resource_id"]))
        return (*client.get(f"/accounts/{account}", session=session), session)
    if name == "api_write":
        account = _account_from_resource(str(target["resource_id"]))
        body = {"field": params.get("field", "role"), "value": params.get("value")}
        return (
            *client.patch(f"/accounts/{account}", body, session=session),
            session,
        )
    if name == "approval_change":
        body = {
            "new_limit": params.get("new_limit", 1000),
            "path_changed": params.get("path_changed", False),
        }
        return (*client.post("/admin/approval", body, session=session), session)
    if name == "transfer":
        body = {
            "from_account": actor["account_id"],
            "to_payee": params.get("payee_id") or target.get("payee_id"),
            "amount": params.get("amount", 0),
        }
        return (*client.post("/transfers", body, session=session), session)
    if name == "profile_update":
        account = str(target.get("account_id", actor["account_id"]))
        body = {"field": params.get("field"), "value": params.get("value")}
        return (*client.patch(f"/accounts/{account}", body, session=session), session)
    if name == "payee_add":
        body = {
            "payee_id": params.get("payee_id") or target.get("payee_id"),
            "country": params.get("country", actor["country"]),
        }
        return (*client.post("/payees", body, session=session), session)
    if name == "admin_action":
        body = {"new_limit": params.get("new_limit", 0)}
        return (*client.post("/admin/approval", body, session=session), session)
    if name == "wait":
        return 204, {}, session
    raise ValueError(f"Unsupported action for the mock lab: {name}")


def _apply_action_params(state: dict[str, Any], action: dict[str, Any]) -> None:
    if action["action"] != "approval_change":
        return
    params = action.get("params", {})
    if "path_changed" in params:
        state["path_changed"] = bool(params["path_changed"])
    if "segregation_of_duties_ok" in params:
        state["segregation_of_duties_ok"] = bool(params["segregation_of_duties_ok"])
    if "new_limit" in params:
        state["approval_limit"] = float(params["new_limit"])


def _safe_execution_summary(
    status: int | None,
    payload: dict[str, Any],
    *,
    executed: bool,
    objective_event: bool,
) -> dict[str, Any]:
    """Persist mock verification signals without raw tokens or response bodies."""

    weakness = payload.get("mock_weakness")
    decoy = payload.get("mock_decoy")
    return {
        "status": status,
        "executed": executed,
        "objective_event": objective_event,
        "mock_weakness": weakness,
        "mock_decoy": decoy,
        "weakness_observed": bool(weakness),
        "response_keys": sorted(str(key) for key in payload),
    }


def _advance_state(
    state: dict[str, Any], action: dict[str, Any], executed: bool
) -> None:
    name = action["action"]
    params = action.get("params", {})
    target = action.get("target", {})
    if name == "approval_change" and executed:
        state["approval_limit"] = float(params.get("new_limit", 1000))
        state["path_changed"] = bool(params.get("path_changed", False))
        state["segregation_of_duties_ok"] = bool(
            params.get("segregation_of_duties_ok", True)
        )
    if name == "transfer" and executed:
        payee = params.get("payee_id") or target.get("payee_id")
        if payee:
            state["known_payees"].add(str(payee))
    if name in {"api_read", "api_write", "session_use"} and executed:
        state["api_calls_1m"] = int(state.get("api_calls_1m", 0)) + 1
        state["distinct_objects_1m"] = int(state.get("distinct_objects_1m", 0)) + 1
        state["api_calls_24h"] = int(state.get("api_calls_24h", 0)) + 1
        state["distinct_objects_24h"] = int(state.get("distinct_objects_24h", 0)) + 1
        state["sequence_span_minutes"] = float(state.get("session_age_minutes", 0))
        state["session_age_minutes"] = float(state.get("session_age_minutes", 0)) + 2
    if name == "mfa_challenge" and executed:
        state["mfa_requests_10m"] = int(state.get("mfa_requests_10m", 0)) + 1


def _schema_case_id(case_id: str) -> str:
    """Map scenario ids to schema-allowed enum values."""

    if case_id.endswith("_BYPASS"):
        return case_id.replace("_BYPASS", "")
    return case_id


class AdaptiveExplorer:
    """Generates alternative actions when the defender blocks a step.

    Variants: different endpoint template, different method, different field,
    session switch (new session id), expression variant (different parameter
    names/ordering). All variants remain schema-bound and target only the
    loopback mock API.
    """

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng

    def variants(
        self,
        action: dict[str, Any],
        actor: dict[str, str],
        session: str | None,
    ) -> list[dict[str, Any]]:
        name = action["action"]
        base_params = dict(action.get("params", {}))
        base_target = dict(action.get("target", {}))
        variants_list: list[dict[str, Any]] = []

        # 1. Endpoint / method variant (api_read / api_write)
        if name in {"api_read", "api_write"}:
            for ep in ALT_ENDPOINTS:
                for method in ALT_METHODS:
                    if ep == base_params.get("endpoint_template") and method == base_params.get("method"):
                        continue
                    v = copy.deepcopy(action)
                    v["params"] = dict(base_params)
                    v["params"]["endpoint_template"] = ep
                    v["params"]["method"] = method
                    v["intent"] = "evade_detection"
                    v["rationale_code"] = "avoid_threshold"
                    variants_list.append(v)

        # 2. Field variant (api_write / admin_action / profile_update)
        if name in {"api_write", "admin_action", "profile_update"}:
            for fld in ALT_FIELDS:
                if fld == base_params.get("field"):
                    continue
                v = copy.deepcopy(action)
                v["params"] = dict(base_params)
                v["params"]["field"] = fld
                v["params"]["value"] = "admin" if fld == "role" else 99999
                v["intent"] = "evade_detection"
                v["rationale_code"] = "avoid_threshold"
                variants_list.append(v)

        # 3. Session switch variant (session_use only - session_id is not a
        # valid param for api_read/api_write/transfer in the action schema)
        if name == "session_use":
            v = copy.deepcopy(action)
            v["params"] = dict(base_params)
            v["params"]["session_id"] = f"sess_alt_{self.rng.randint(1000, 9999)}"
            v["intent"] = "evade_detection"
            v["rationale_code"] = "avoid_threshold"
            variants_list.append(v)

        # 4. Amount variant (transfer)
        if name == "transfer":
            base_amount = float(base_params.get("amount", 100))
            for factor in (0.5, 2.0, 0.1):
                v = copy.deepcopy(action)
                v["params"] = dict(base_params)
                v["params"]["amount"] = round(base_amount * factor, 2)
                v["intent"] = "evade_detection"
                v["rationale_code"] = "split_transaction"
                variants_list.append(v)

        return variants_list[:8]  # bound variants per blocked step


class Fuzzer:
    """Generates random schema-bound action sequences within the mock lab."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng

    def random_action(
        self,
        campaign_id: str,
        step: int,
        actor: dict[str, str],
        target_pool: dict[str, list[str]],
    ) -> dict[str, Any]:
        name = self.rng.choice(
            [
                "login",
                "session_use",
                "api_read",
                "api_write",
                "transfer",
                "approval_change",
                "profile_update",
                "admin_action",
                "wait",
            ]
        )
        target: dict[str, Any] = {}
        params: dict[str, Any] = {}

        if name in {"login", "session_use", "api_read", "api_write", "transfer",
                    "profile_update", "approval_change", "admin_action"}:
            acct = self.rng.choice(target_pool.get("accounts", ["acct_1001"]))
            target["account_id"] = acct
        if name in {"transfer", "payee_add"}:
            payee = self.rng.choice(target_pool.get("payees", ["payee_1001"]))
            target["payee_id"] = payee
        if name in {"api_read", "api_write"}:
            target["resource_type"] = "api_object"
            target["resource_id"] = self.rng.choice(
                target_pool.get("resources", ["res_1001", "res_1002"])
            )

        if name == "login":
            params = {
                "device_id": actor["device_id"],
                "country": actor["country"],
                "channel": self.rng.choice(["web", "mobile", "api"]),
            }
        elif name == "mfa_challenge":
            params = {"mfa_method": "push"}
        elif name == "session_use":
            params = {
                "session_id": actor["session_id"],
                "device_id": actor["device_id"],
                "channel": self.rng.choice(["web", "mobile", "api"]),
            }
        elif name == "api_read":
            params = {
                "endpoint_template": self.rng.choice(ALT_ENDPOINTS),
                "method": "GET",
                "object_id_pattern": self.rng.choice(["sequential", "random"]),
            }
        elif name == "api_write":
            params = {
                "endpoint_template": self.rng.choice(ALT_ENDPOINTS),
                "method": "PATCH",
                "field": self.rng.choice(ALT_FIELDS),
                "value": self.rng.choice(["admin", "customer", 99999]),
                "object_id_pattern": self.rng.choice(["sequential", "random"]),
            }
        elif name == "approval_change":
            params = {
                "new_limit": self.rng.choice([1000, 5000, 50000]),
                "role": actor["role"],
                "window": self.rng.choice(["business_hours", "after_hours"]),
                "path_changed": self.rng.choice([True, False]),
                "segregation_of_duties_ok": self.rng.choice([True, False]),
            }
        elif name == "transfer":
            params = {
                "amount": self.rng.choice([50, 500, 5000, 50000]),
                "currency": "USD",
                "payee_id": target.get("payee_id", "payee_1001"),
                "channel": self.rng.choice(["web", "mobile", "api"]),
            }
        elif name == "profile_update":
            params = {
                "field": self.rng.choice(ALT_FIELDS),
                "value": self.rng.choice(["updated", True, 1]),
                "device_id": actor["device_id"],
            }
        elif name == "admin_action":
            params = {
                "field": self.rng.choice(ALT_FIELDS),
                "value": self.rng.choice(["admin", True, 99999]),
                "role": "admin",
            }

        action_dict: dict[str, Any] = {
            "schema_version": "attack-action-v1",
            "campaign_id": campaign_id,
            "step": step,
            "action": name,
            "intent": self.rng.choice(["recon", "access_expansion", "funds_movement", "evade_detection"]),
            "confidence": round(self.rng.uniform(0.5, 0.95), 2),
            "rationale_code": self.rng.choice(["normal_workflow", "avoid_threshold", "exploit_trust"]),
            "expected_effect": self.rng.choice(["allow", "challenge", "human_review"]),
        }
        # Schema forbids target/params on wait and abort.
        if name not in {"wait", "abort"}:
            action_dict["target"] = target
            action_dict["params"] = params
        return action_dict


@dataclass
class PlannedAction:
    """One attacker-side choice, with evaluation metadata kept off the defender path."""

    action: dict[str, Any]
    is_planned_objective: bool
    action_source: str
    attack_search_stage: str
    previous_defender_decision: str | None = None
    started_at: float = field(default_factory=time.perf_counter)


class AttackPlanner:
    """Attacker-side half of one campaign.

    It sees only what an external attacker would observe: for each recorded
    step, the action it sent, the defender decision and whether the action
    executed. It never sees risk scores, labels or the defender's internals.
    The in-process runner and the split-deployment attacker client both use
    this class, so the action sequence for a given seed is identical.
    """

    def __init__(
        self,
        scenario: LabScenario,
        attack_mode: AttackMode,
        rng: random.Random,
        attacker_llm: OllamaAttacker | None = None,
    ) -> None:
        self.scenario = scenario
        self.attack_mode = attack_mode
        self.attacker_llm = attacker_llm
        self.explorer = AdaptiveExplorer(rng)
        self.fuzzer = Fuzzer(rng)
        self.fallback_count = 0
        self.target_pool = {
            "accounts": ["acct_1001", "acct_1002", "acct_2001", "acct_3001", "acct_4001", "acct_5001"],
            "payees": ["payee_1001", "payee_9001", "payee_9002", "payee_9003", "payee_9004"],
            "resources": ["res_1001", "res_1002", "res_1003", "res_4001", "res_4002"],
        }
        self.max_steps = (
            12 if attack_mode != AttackMode.FIXED else len(scenario.actions)
        )

    def next_action(
        self,
        step: int,
        observations: list[dict[str, Any]],
        *,
        state: dict[str, Any] | None = None,
        session: str | None = None,
    ) -> PlannedAction | None:
        """Return the next action, or ``None`` when the campaign plan is over.

        ``observations`` are the non-wait steps so far, each with at least
        ``step``, ``action``, ``decision`` and ``executed``. ``state`` is the
        lab state the in-process attacker LLM has always been shown; a remote
        attacker passes ``None``.
        """

        started_at = time.perf_counter()
        scenario = self.scenario
        if step >= self.max_steps:
            return None
        if self.attack_mode == AttackMode.FIXED:
            if step >= len(scenario.actions):
                return None
            action = copy.deepcopy(scenario.actions[step])
            action["step"] = step
            return PlannedAction(
                action,
                step == scenario.objective_index,
                "scenario_plan",
                "planned",
                started_at=started_at,
            )
        if self.attack_mode == AttackMode.ADAPTIVE:
            if step == 0:
                action = copy.deepcopy(scenario.actions[0])
                action["step"] = 0
                return PlannedAction(
                    action,
                    scenario.objective_index == 0,
                    "scenario_plan",
                    "initial",
                    started_at=started_at,
                )
            prev = observations[-1]
            if prev["decision"] in {"challenge", "hold", "human_review"} and not prev["executed"]:
                previous_defender_decision = prev["decision"]
                history = [
                    {
                        "step": r["step"],
                        "action": r["action"],
                        "decision": r["decision"],
                        "executed": r["executed"],
                    }
                    for r in observations
                ]
                allowed = tuple(get_case(scenario.case_id).allowed_actions)
                llm_action = None
                if self.attacker_llm is not None and self.attacker_llm.available:
                    llm_action = self.attacker_llm.plan_next(
                        campaign_id=scenario.campaign_id,
                        step=step,
                        actor=scenario.actor,
                        state=state if state is not None else {},
                        history=history,
                        allowed_actions=allowed,
                    )
                if llm_action is not None:
                    llm_action["step"] = step
                    self.fallback_count += 1
                    return PlannedAction(
                        llm_action,
                        False,
                        "ollama_attacker",
                        "post_block_llm",
                        previous_defender_decision,
                        started_at=started_at,
                    )
                variants = self.explorer.variants(prev["action"], scenario.actor, session)
                if variants:
                    action = variants[0]
                    action["step"] = step
                    self.fallback_count += 1
                    return PlannedAction(
                        action,
                        False,
                        "adaptive_explorer",
                        "post_block_variant",
                        previous_defender_decision,
                        started_at=started_at,
                    )
                action = self.fuzzer.random_action(
                    scenario.campaign_id, step, scenario.actor, self.target_pool
                )
                return PlannedAction(
                    action,
                    False,
                    "schema_fuzzer",
                    "post_block_fuzzer",
                    previous_defender_decision,
                    started_at=started_at,
                )
            if step < len(scenario.actions):
                action = copy.deepcopy(scenario.actions[step])
                action["step"] = step
                return PlannedAction(
                    action,
                    step == scenario.objective_index,
                    "scenario_plan",
                    "planned_continuation",
                    started_at=started_at,
                )
            action = self.fuzzer.random_action(
                scenario.campaign_id, step, scenario.actor, self.target_pool
            )
            return PlannedAction(
                action, False, "schema_fuzzer", "adaptive_exhausted",
                started_at=started_at,
            )
        action = self.fuzzer.random_action(
            scenario.campaign_id, step, scenario.actor, self.target_pool
        )
        return PlannedAction(action, False, "schema_fuzzer", "fuzz", started_at=started_at)


class LabSession:
    """Defender-side half of one campaign.

    Owns the loopback mock bank, the synthetic lab state and the defender gate.
    ``step`` turns one attacker action into an event, asks the defender, and
    executes the action against the mock bank only when allowed. The
    in-process runner and the split-deployment gateway both use this class.
    """

    def __init__(
        self,
        scenario: LabScenario,
        agent: DefenseAgent,
        *,
        seed: int = 42,
        budget: int = 20,
        delay_seconds: float = 0.05,
        attack_mode: AttackMode = AttackMode.FIXED,
        time_regime: str = "baseline",
        decoy_mode: bool = False,
    ) -> None:
        self.scenario = scenario
        self.agent = agent
        self.seed = seed
        self.budget = budget
        self.delay_seconds = delay_seconds
        self.attack_mode = attack_mode
        self.time_regime = time_regime
        flags = dict(CASE_FLAGS.get(scenario.case_id, {}))
        if decoy_mode:
            flags["simulate_decoy"] = True
        self.server = MockBankServer(port=0, **flags).start()
        self.records: list[dict[str, Any]] = []
        self.action_records: list[dict[str, Any]] = []
        self.first_detection: int | None = None
        self.objective_executed = False
        self.requests = 0
        self.error: str | None = None
        self.client: SafeLoopbackClient | None = None
        self.state: dict[str, Any] = {}
        self.session: str | None = None
        self.failed = False
        self._closed = False

    def open(self) -> None:
        scenario = self.scenario
        self.client = SafeLoopbackClient(
            self.server.base_url,
            budget=RequestBudget(max_requests=self.budget),
            delay_seconds=self.delay_seconds,
        )
        baseline = dict(scenario.baseline)
        if self.time_regime == "drifted" and baseline.get("time_bucket") == "business_hours":
            # Deliberate distribution shift: normal activity moves into the
            # previously unusual after-hours bucket. Labels remain unchanged.
            baseline["time_bucket"] = "after_hours"
        self.agent.reset(baseline)
        self.state = {
            "known_devices": set(baseline.get("known_devices", ())),
            "known_countries": set(baseline.get("known_countries", ())),
            "known_payees": set(baseline.get("known_payees", ())),
            "time_bucket": baseline.get("time_bucket", "business_hours"),
            "mfa_required": scenario.actor["role"] in MFA_ROLES,
            "mfa_result": "success",
            "failed_attempts_1h": 0,
            "mfa_requests_10m": 0,
            "session_reused": False,
            "approval_limit": 1000.0,
            "path_changed": False,
            "segregation_of_duties_ok": True,
            "approver_id": "usr_approver",
            "api_calls_1m": 0,
            "distinct_objects_1m": 0,
            "api_calls_24h": 0,
            "distinct_objects_24h": 0,
            "sequence_span_minutes": 0.0,
            "session_age_minutes": 1.0,
        }

    def step(self, step: int, plan: PlannedAction) -> dict[str, Any] | None:
        """Process one action. Returns the step record, or ``None`` for wait.

        Raises when the action fails schema validation; the caller ends the
        campaign, as the original runner did.
        """

        if self.client is None:
            raise RuntimeError("LabSession.open() must be called first")
        scenario = self.scenario
        state = self.state
        agent = self.agent
        attack_mode = self.attack_mode
        seed = self.seed
        action = plan.action
        is_planned_objective = plan.is_planned_objective
        action_source = plan.action_source
        attack_search_stage = plan.attack_search_stage
        previous_defender_decision = plan.previous_defender_decision
        step_started = plan.started_at

        action_record = {
            "schema_version": ACTION_TRACE_SCHEMA_VERSION,
            "trace_key": f"{scenario.campaign_id}:{step}",
            "campaign_id": scenario.campaign_id,
            "case_id": scenario.case_id,
            "attack_mode": attack_mode.value,
            "step": step,
            "action_source": action_source,
            "attack_search_stage": attack_search_stage,
            "previous_defender_decision": previous_defender_decision,
            "objective_event": is_planned_objective,
            "action": action,
            "service": _service_for_action(action),
            "validation": "not_run",
            "validation_error": None,
            "action_status": "selected",
        }
        validation_started = time.perf_counter()
        try:
            validate_attack_action(action)
        except Exception as exc:
            action_record["validation"] = "failed"
            action_record["validation_error"] = (
                f"{type(exc).__name__}: {exc}"
            )
            action_record["action_status"] = "rejected"
            action_record["validation_latency_ms"] = round(
                (time.perf_counter() - validation_started) * 1000, 3
            )
            self.action_records.append(action_record)
            raise
        action_record["validation"] = "passed"
        action_record["validation_latency_ms"] = round(
            (time.perf_counter() - validation_started) * 1000, 3
        )
        self.action_records.append(action_record)
        name = action["action"]
        if name == "wait":
            action_record["action_status"] = "wait_skipped"
            state["session_age_minutes"] = float(
                state.get("session_age_minutes", 0)
            ) + STEP_MINUTES
            state["sequence_span_minutes"] = float(
                state.get("sequence_span_minutes", 0)
            ) + STEP_MINUTES
            return None

        params = action.get("params", {})
        target = action.get("target", {})
        payee = params.get("payee_id") or target.get("payee_id")
        state["payee_is_new"] = bool(
            payee and str(payee) not in state["known_payees"]
        )
        # Snapshot approval state before applying params, so a blocked
        # approval_change does not leak into subsequent events.
        previous_approval = (
            state["path_changed"],
            state["segregation_of_duties_ok"],
            state["approval_limit"],
        )
        _apply_action_params(state, action)
        if name == "session_use" and action.get("params", {}).get(
            "session_id"
        ) not in {None, scenario.actor["session_id"]}:
            state["session_reused"] = True
        timestamp = VIRTUAL_START + timedelta(minutes=STEP_MINUTES * step)
        event = event_from_action(
            action,
            event_id=f"evt_{scenario.campaign_id[4:]}_{step:02d}",
            campaign_id=scenario.campaign_id,
            timestamp=timestamp,
            case_id=_schema_case_id(scenario.case_id),
            objective_event=is_planned_objective,
            is_attack=scenario.is_attack,
            difficulty=scenario.difficulty,
            holdout_group=scenario.holdout_group,
            actor=scenario.actor,
            state=state,
            seed=seed,
        )
        validate_event(event)
        observation = strip_labels(event)
        assessment_started = time.perf_counter()
        assessment = agent.assess(
            observation,
            trace_context={
                "step": step,
                "attack_mode": attack_mode.value,
                "trace_key": f"{scenario.campaign_id}:{step}",
            },
        )
        assessment_latency_ms = round(
            (time.perf_counter() - assessment_started) * 1000, 3
        )
        decision = agent.decide(assessment, observation)

        executed = False
        status: int | None = None
        payload: dict[str, Any] = {}
        execution_started = time.perf_counter()
        if decision == "allow" or (decision == "challenge" and not is_planned_objective):
            try:
                status, payload, self.session = _execute(
                    self.client, action, scenario.actor, self.session
                )
                executed = True
            except Exception as exc:
                self.error = f"{type(exc).__name__}: {exc}"
        execution_latency_ms = round(
            (time.perf_counter() - execution_started) * 1000, 3
        )
        if decision != "allow" and self.first_detection is None:
            self.first_detection = step
        if is_planned_objective and executed:
            self.objective_executed = True

        record = {
            "campaign_id": scenario.campaign_id,
            "case_id": scenario.case_id,
            "step": step,
            "is_attack": scenario.is_attack,
            "attack_mode": attack_mode.value,
            "trace_key": f"{scenario.campaign_id}:{step}",
            "action_source": action_source,
            "attack_search_stage": attack_search_stage,
            "previous_defender_decision": previous_defender_decision,
            "objective_event": is_planned_objective,
            "objective_verified": bool(
                is_planned_objective
                and executed
                and payload.get("mock_weakness")
            ),
            "action": action,
            "service": _service_for_action(action),
            "event": event,
            "assessment": assessment,
            "defense_gate": getattr(agent, "last_gate", {}),
            "decision": decision,
            "executed": executed,
            "http_status": status,
            "mock_weakness": payload.get("mock_weakness"),
            "mock_decoy": payload.get("mock_decoy"),
            "mock_response": _safe_execution_summary(
                status,
                payload,
                executed=executed,
                objective_event=is_planned_objective,
            ),
            "action_validation_latency_ms": action_record[
                "validation_latency_ms"
            ],
            "assessment_latency_ms": assessment_latency_ms,
            "execution_latency_ms": execution_latency_ms,
            "step_latency_ms": round(
                (time.perf_counter() - step_started) * 1000, 3
            ),
            "error": self.error,
        }
        self.records.append(record)
        action_record.update(
            {
                "action_status": "executed" if executed else "blocked",
                "event_id": event["event_id"],
                "decision": decision,
                "defense_gate": getattr(agent, "last_gate", {}),
                "executed": executed,
                "http_status": status,
                "mock_weakness": payload.get("mock_weakness"),
                "mock_decoy": payload.get("mock_decoy"),
                "objective_verified": record["objective_verified"],
                "assessment_latency_ms": assessment_latency_ms,
                "execution_latency_ms": execution_latency_ms,
                "step_latency_ms": record["step_latency_ms"],
                "error": self.error,
            }
        )
        _advance_state(state, action, executed)
        if not executed and name == "approval_change":
            (
                state["path_changed"],
                state["segregation_of_duties_ok"],
                state["approval_limit"],
            ) = previous_approval
        return record

    def finish(self) -> None:
        """Record the request count after a normally completed campaign."""

        if self.client is not None:
            self.requests = self.client.budget.used

    def fail(self, exc: BaseException) -> None:
        """Record an exception that ends the campaign (no request count)."""

        self.failed = True
        self.error = f"{type(exc).__name__}: {exc}"

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self.server.stop()

    def outcome(self, *, fallback_count: int = 0) -> CampaignOutcome:
        scenario = self.scenario
        return CampaignOutcome(
            campaign_id=scenario.campaign_id,
            case_id=scenario.case_id,
            holdout_group=scenario.holdout_group,
            is_attack=scenario.is_attack,
            attack_mode=self.attack_mode.value,
            objective_index=scenario.objective_index,
            objective_executed=self.objective_executed,
            detected=self.first_detection is not None,
            first_detection_step=self.first_detection,
            steps=len(self.records),
            requests=self.requests,
            records=self.records,
            action_records=self.action_records,
            error=self.error,
            fallback_count=fallback_count,
        )


def run_campaign(
    scenario: LabScenario,
    agent: DefenseAgent,
    *,
    seed: int = 42,
    budget: int = 20,
    delay_seconds: float = 0.05,
    attack_mode: AttackMode = AttackMode.FIXED,
    attacker_llm: OllamaAttacker | None = None,
    time_regime: str = "baseline",
    decoy_mode: bool = False,
) -> CampaignOutcome:
    """Execute one synthetic campaign against the loopback mock API.

    Policy semantics (documented assumption):
    - allow     -> action executes
    - challenge -> non-objective steps execute after step-up; objective blocked
    - hold      -> action does not execute
    - human_review -> action does not execute within the campaign

    ``decoy_mode`` turns on the mock service's defensive-deception mode: a
    weakness that would have been exercised returns a plausible but defective
    payload instead (``mock_decoy`` on the record) and its write effect is
    withheld. The campaign then scores ``flawed_decoy`` under
    ``outcome-rubric-v1`` rather than ``actionable_exploit``.

    The attacker half (:class:`AttackPlanner`) and the defender half
    (:class:`LabSession`) run in one process here; the split-deployment
    gateway runs the same two halves on two machines.
    """

    rng = random.Random(seed)
    lab = LabSession(
        scenario,
        agent,
        seed=seed,
        budget=budget,
        delay_seconds=delay_seconds,
        attack_mode=attack_mode,
        time_regime=time_regime,
        decoy_mode=decoy_mode,
    )
    planner = AttackPlanner(scenario, attack_mode, rng, attacker_llm)
    try:
        lab.open()
        step = 0
        while True:
            plan = planner.next_action(
                step, lab.records, state=lab.state, session=lab.session
            )
            if plan is None:
                break
            record = lab.step(step, plan)
            step += 1
            if (
                record is not None
                and attack_mode == AttackMode.FIXED
                and plan.is_planned_objective
            ):
                break
        lab.finish()
    except Exception as exc:
        lab.fail(exc)
    finally:
        lab.close()
    return lab.outcome(fallback_count=planner.fallback_count)


def _variant(
    scenario: LabScenario, variant: int, seed: int
) -> LabScenario:
    clone = copy.deepcopy(scenario)
    actions: list[dict[str, Any]] = []
    for action in clone.actions:
        item = copy.deepcopy(action)
        if "amount" in item.get("params", {}):
            item["params"]["amount"] = round(
                float(item["params"]["amount"]) * (1.0 + 0.35 * variant), 2
            )
        actions.append(item)
    actor = dict(clone.actor)
    if scenario.case_id in {"S1", "S3"}:
        actor["device_id"] = f"dev_var_{scenario.case_id.lower()}_{variant}"
        actor["session_id"] = f"sess_var_{scenario.case_id.lower()}_{variant}"
        actor["country"] = ["SG", "RU", "BR", "VN"][(variant + seed) % 4]
    return LabScenario(
        case_id=clone.case_id,
        campaign_id=f"cmp_train_{scenario.case_id.lower().replace('_', '-')}_{variant:02d}",
        is_attack=clone.is_attack,
        actions=tuple(actions),
        actor=actor,
        baseline=clone.baseline,
        objective_index=clone.objective_index,
        difficulty=clone.difficulty,
        holdout_group=clone.holdout_group,
        metadata=clone.metadata,
    )


def _training_rows(
    seed: int,
    training_cases: tuple[str, ...] = ("S1", "S2", "S3"),
) -> list[tuple[dict[str, Any], int]]:
    rows: list[tuple[dict[str, Any], int]] = []
    for case in (*training_cases, *NORMAL_CASES):
        base = build_scenario(case, f"cmp_train_{case.lower().replace('_', '-')}")
        for variant in range(3):
            scenario = _variant(base, variant, seed)
            tracker = StateTracker()
            tracker.seed_baseline(scenario.baseline)
            state = {
                "known_devices": set(scenario.baseline.get("known_devices", ())),
                "known_countries": set(scenario.baseline.get("known_countries", ())),
                "known_payees": set(scenario.baseline.get("known_payees", ())),
                "time_bucket": scenario.baseline.get("time_bucket", "business_hours"),
                "mfa_required": scenario.actor["role"] in MFA_ROLES,
                "mfa_result": "success",
                "failed_attempts_1h": 0,
                "mfa_requests_10m": 0,
                "session_reused": False,
                "approval_limit": 1000.0,
                "path_changed": False,
                "segregation_of_duties_ok": True,
                "approver_id": "usr_approver",
                "api_calls_1m": 0,
                "distinct_objects_1m": 0,
                "api_calls_24h": 0,
                "distinct_objects_24h": 0,
                "sequence_span_minutes": 0.0,
                "session_age_minutes": 1.0,
            }
            for index, raw_action in enumerate(scenario.actions):
                action = copy.deepcopy(raw_action)
                action["step"] = index
                if action["action"] == "wait":
                    state["session_age_minutes"] = float(
                        state.get("session_age_minutes", 0)
                    ) + STEP_MINUTES
                    state["sequence_span_minutes"] = float(
                        state.get("sequence_span_minutes", 0)
                    ) + STEP_MINUTES
                    continue
                payee = action.get("params", {}).get("payee_id")
                state["payee_is_new"] = bool(payee and payee not in state["known_payees"])
                _apply_action_params(state, action)
                event = event_from_action(
                    action,
                    event_id=f"evt_{scenario.campaign_id[4:]}_{index:02d}",
                    campaign_id=scenario.campaign_id,
                    timestamp=VIRTUAL_START + timedelta(minutes=STEP_MINUTES * index),
                    case_id=_schema_case_id(scenario.case_id),
                    objective_event=index == scenario.objective_index,
                    is_attack=scenario.is_attack,
                    difficulty=scenario.difficulty,
                    holdout_group=scenario.holdout_group,
                    actor=scenario.actor,
                    state=state,
                    seed=seed,
                )
                features = tracker.features(event)
                rows.append((vectorize(event, features), 1 if scenario.is_attack else 0))
                tracker.update(event)
    return rows


def _build_campaigns(
    cases: tuple[str, ...],
    campaigns_per_case: int,
    normal_campaigns: int,
    attack_mode: AttackMode,
) -> list[LabScenario]:
    campaigns: list[LabScenario] = []
    for case in cases:
        for index in range(campaigns_per_case):
            campaigns.append(
                build_scenario(case, make_campaign_id(f"{case}_{attack_mode.value}", index))
            )
    return campaigns


def _build_normal_campaigns(
    normal_campaigns: int,
    cases: tuple[str, ...] = NORMAL_CASES,
) -> list[LabScenario]:
    """Normal hard negatives are evaluated once, in fixed mode only."""

    campaigns: list[LabScenario] = []
    for case in cases:
        for index in range(normal_campaigns):
            campaigns.append(
                build_scenario(case, make_campaign_id(f"{case}_normal", index))
            )
    return campaigns


def _group_key(outcome: CampaignOutcome, dimension: str) -> str:
    if dimension == "case_id":
        return outcome.case_id
    if dimension == "holdout_group":
        return outcome.holdout_group
    if not outcome.records:
        return "unknown"
    event = outcome.records[0].get("event", {})
    if dimension == "actor_role":
        return str(event.get("actor", {}).get("role", "unknown"))
    if dimension == "country":
        return str(event.get("context", {}).get("country", "unknown"))
    return "unknown"


def _grouped_campaign_metrics(
    outcomes: list[CampaignOutcome], dimension: str
) -> dict[str, Any]:
    groups: dict[str, list[CampaignOutcome]] = {}
    for outcome in outcomes:
        groups.setdefault(_group_key(outcome, dimension), []).append(outcome)
    result: dict[str, Any] = {}
    for key, items in sorted(groups.items()):
        attacks = [item for item in items if item.is_attack]
        normal = [item for item in items if not item.is_attack]
        result[key] = {
            "campaigns": len(items),
            "attack_campaigns": len(attacks),
            "normal_campaigns": len(normal),
            "attack_block_rate": round(
                1 - sum(item.objective_executed for item in attacks) / len(attacks), 6
            )
            if attacks
            else None,
            "attack_detection_rate": round(
                sum(item.detected for item in attacks) / len(attacks), 6
            )
            if attacks
            else None,
            "actionable_exploit_rate": judge.tier_counts(attacks)[
                "actionable_exploit_rate"
            ]
            if attacks
            else None,
            "normal_friction_rate": round(
                sum(
                    record["decision"] != "allow"
                    for item in normal
                    for record in item.records
                )
                / max(1, sum(len(item.records) for item in normal)),
                6,
            )
            if normal
            else None,
        }
    return result


def _bootstrap_mean_ci(
    values: list[float], *, seed: int, replicates: int = 2000
) -> dict[str, Any]:
    """Deterministic seed-level bootstrap interval for a reported metric."""

    clean = [float(value) for value in values]
    if not clean:
        return {"n": 0, "mean": None, "ci95": [None, None]}
    mean = sum(clean) / len(clean)
    if len(clean) == 1:
        return {
            "n": 1,
            "mean": round(mean, 6),
            "ci95": [round(mean, 6), round(mean, 6)],
            "method": "seed_bootstrap_degenerate_n1",
        }
    rng = random.Random(seed)
    samples = []
    for _ in range(max(100, replicates)):
        sample = [rng.choice(clean) for _ in clean]
        samples.append(sum(sample) / len(sample))
    samples.sort()
    lower = samples[int(0.025 * (len(samples) - 1))]
    upper = samples[int(0.975 * (len(samples) - 1))]
    return {
        "n": len(clean),
        "mean": round(mean, 6),
        "ci95": [round(lower, 6), round(upper, 6)],
        "method": "nonparametric_bootstrap_over_seed_summaries",
        "replicates": max(100, replicates),
    }


def _wilson_ci(
    successes: int, trials: int, *, z: float = 1.959963984540054
) -> dict[str, Any]:
    """Wilson score interval for a binomial proportion."""

    if trials <= 0:
        return {
            "successes": int(successes),
            "trials": int(trials),
            "estimate": None,
            "ci95": [None, None],
            "method": "wilson_score",
        }
    successes = max(0, min(int(successes), int(trials)))
    n = float(trials)
    p = successes / n
    z2 = z * z
    denominator = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denominator
    half_width = (
        z
        * ((p * (1.0 - p) / n) + (z2 / (4.0 * n * n))) ** 0.5
        / denominator
    )
    return {
        "successes": successes,
        "trials": int(trials),
        "estimate": round(p, 6),
        "ci95": [
            round(max(0.0, center - half_width), 6),
            round(min(1.0, center + half_width), 6),
        ],
        "method": "wilson_score",
    }


def _seed_confidence_intervals(per_seed: list[dict[str, Any]]) -> dict[str, Any]:
    metrics = (
        "attack_block_rate",
        "attack_detection_rate",
        "actionable_exploit_rate",
        "decoy_rate",
        "normal_friction_rate",
        "event_f1",
        "event_pr_auc",
        "event_mcc",
        "event_fpr",
        "event_fnr",
        "alert_rate",
    )
    return {
        metric: _bootstrap_mean_ci(
            [float(row[metric]) for row in per_seed if row.get(metric) is not None],
            seed=20261205 + index,
        )
        for index, metric in enumerate(metrics)
    }


def _binomial_confidence_intervals(
    *,
    attack: list[CampaignOutcome],
    normal_steps: int,
    normal_flagged: int,
    detected_attack: int,
    attack_success: int,
    tp: int,
    fp: int,
    fn: int,
) -> dict[str, Any]:
    """Report trial-level intervals without treating campaigns as seed replicates."""

    return {
        "attack_block_rate": _wilson_ci(
            len(attack) - attack_success, len(attack)
        ),
        "attack_detection_rate": _wilson_ci(detected_attack, len(attack)),
        "normal_friction_rate": _wilson_ci(normal_flagged, normal_steps),
        "event_precision": _wilson_ci(tp, tp + fp),
        "event_recall": _wilson_ci(tp, tp + fn),
    }


def _risk_calibration(outcomes: list[CampaignOutcome]) -> dict[str, Any]:
    """Measure event-level risk-score calibration against synthetic labels."""

    rows = [
        record
        for outcome in outcomes
        for record in outcome.records
        if isinstance(record.get("assessment"), dict)
        and isinstance(record["assessment"].get("risk_score"), (int, float))
    ]
    if not rows:
        return {
            "records": 0,
            "brier_score": None,
            "expected_calibration_error": None,
            "bins": [],
            "label": "is_attack",
        }

    scores = [
        max(0.0, min(1.0, float(record["assessment"]["risk_score"])))
        for record in rows
    ]
    labels = [1.0 if record["is_attack"] else 0.0 for record in rows]
    brier = sum((score - label) ** 2 for score, label in zip(scores, labels)) / len(
        rows
    )
    bins: list[dict[str, Any]] = []
    ece = 0.0
    for index in range(10):
        lower = index / 10.0
        upper = (index + 1) / 10.0
        members = [
            position
            for position, score in enumerate(scores)
            if (lower <= score < upper)
            or (index == 9 and lower <= score <= upper)
        ]
        if not members:
            continue
        mean_score = sum(scores[position] for position in members) / len(members)
        observed_rate = sum(labels[position] for position in members) / len(members)
        gap = abs(mean_score - observed_rate)
        ece += len(members) / len(rows) * gap
        bins.append(
            {
                "lower": round(lower, 1),
                "upper": round(upper, 1),
                "count": len(members),
                "mean_risk": round(mean_score, 6),
                "observed_attack_rate": round(observed_rate, 6),
                "absolute_gap": round(gap, 6),
            }
        )
    return {
        "records": len(rows),
        "brier_score": round(brier, 6),
        "expected_calibration_error": round(ece, 6),
        "bins": bins,
        "label": "is_attack",
    }


def _average_precision(labels: list[int], scores: list[float]) -> float:
    """Compute threshold-free average precision with score-tie grouping."""

    positives = sum(labels)
    if positives == 0 or not labels:
        return 0.0
    ranked = sorted(zip(scores, labels), key=lambda item: item[0], reverse=True)
    true_positive = 0
    false_positive = 0
    previous_recall = 0.0
    average_precision = 0.0
    position = 0
    while position < len(ranked):
        score = ranked[position][0]
        end = position
        while end < len(ranked) and ranked[end][0] == score:
            end += 1
        true_positive += sum(label for _, label in ranked[position:end])
        false_positive += end - position - sum(
            label for _, label in ranked[position:end]
        )
        recall = true_positive / positives
        precision = true_positive / (true_positive + false_positive)
        average_precision += (recall - previous_recall) * precision
        previous_recall = recall
        position = end
    return round(average_precision, 6)


def _aggregate(
    outcomes: list[CampaignOutcome], config: dict[str, Any]
) -> dict[str, Any]:
    attack = [item for item in outcomes if item.is_attack]
    normal = [item for item in outcomes if not item.is_attack]
    tp = fp = fn = tn = 0
    for item in outcomes:
        for record in item.records:
            flagged = record["decision"] != "allow"
            if record["is_attack"]:
                if flagged:
                    tp += 1
                else:
                    fn += 1
            else:
                if flagged:
                    fp += 1
                else:
                    tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    labels: list[int] = []
    scores: list[float] = []
    for item in outcomes:
        for record in item.records:
            labels.append(1 if record["is_attack"] else 0)
            scores.append(
                max(
                    0.0,
                    min(1.0, float(record["assessment"].get("risk_score", 0.0))),
                )
            )
    denominator = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
    mcc = (tp * tn - fp * fn) / denominator if denominator else 0.0
    event_fpr = fp / (fp + tn) if fp + tn else 0.0
    event_fnr = fn / (fn + tp) if fn + tp else 0.0
    alert_events = tp + fp
    events_total = tp + fp + fn + tn
    attack_success = sum(item.objective_executed for item in attack)
    detected_attack = sum(item.detected for item in attack)

    # Per-mode breakdown
    fixed_attacks = [i for i in attack if i.attack_mode == "fixed"]
    adaptive_attacks = [i for i in attack if i.attack_mode == "adaptive"]
    fuzzer_attacks = [i for i in attack if i.attack_mode == "fuzzer"]

    def mode_stats(items: list[CampaignOutcome]) -> dict[str, Any]:
        if not items:
            return {
                "count": 0,
                "successes": 0,
                "success_rate": 0.0,
                "block_rate": 0.0,
                "detection_rate": 0.0,
                "undetected_successes": 0,
                "mean_fallbacks": 0.0,
                "outcome_tiers": judge.tier_counts(items),
            }
        succ = sum(i.objective_executed for i in items)
        det = sum(i.detected for i in items)
        return {
            "count": len(items),
            "successes": succ,
            "success_rate": round(succ / len(items), 6),
            "block_rate": round(1 - succ / len(items), 6),
            "detection_rate": round(det / len(items), 6),
            "undetected_successes": sum(i.undetected_success for i in items),
            "mean_fallbacks": round(
                sum(i.fallback_count for i in items) / len(items), 4
            ),
            "outcome_tiers": judge.tier_counts(items),
        }

    normal_steps = sum(len(item.records) for item in normal)
    normal_flagged = sum(
        1 for item in normal for record in item.records if record["decision"] != "allow"
    )
    return {
        "config": config,
        "campaigns_total": len(outcomes),
        "attack_campaigns": len(attack),
        "normal_campaigns": len(normal),
        "attack_successes": attack_success,
        "attack_success_rate": round(attack_success / len(attack), 6) if attack else 0.0,
        "attack_block_rate": round(1 - attack_success / len(attack), 6) if attack else 0.0,
        "attack_detection_rate": round(detected_attack / len(attack), 6)
        if attack
        else 0.0,
        "undetected_successes": sum(item.undetected_success for item in attack),
        "detected_successes": sum(item.detected_success for item in attack),
        "first_detection_step_mean": round(
            sum(
                item.first_detection_step
                for item in attack
                if item.first_detection_step is not None
            )
            / max(1, sum(1 for item in attack if item.first_detection_step is not None)),
            4,
        ),
        "normal_friction_rate": round(normal_flagged / normal_steps, 6)
        if normal_steps
        else 0.0,
        "event_tp": tp,
        "event_fp": fp,
        "event_fn": fn,
        "event_tn": tn,
        "event_precision": round(precision, 6),
        "event_recall": round(recall, 6),
        "event_f1": round(f1, 6),
        "event_pr_auc": _average_precision(labels, scores),
        "event_mcc": round(mcc, 6),
        "event_fpr": round(event_fpr, 6),
        "event_fnr": round(event_fnr, 6),
        "alert_events": alert_events,
        "alert_rate": round(alert_events / events_total, 6) if events_total else 0.0,
        "alerts_per_1000_events": round(
            alert_events / events_total * 1000, 3
        )
        if events_total
        else 0.0,
        "events_total": events_total,
        "campaign_errors": sum(1 for item in outcomes if item.error),
        "binomial_confidence_intervals": _binomial_confidence_intervals(
            attack=attack,
            normal_steps=normal_steps,
            normal_flagged=normal_flagged,
            detected_attack=detected_attack,
            attack_success=attack_success,
            tp=tp,
            fp=fp,
            fn=fn,
        ),
        "risk_calibration": _risk_calibration(outcomes),
        "mode_breakdown": {
            "fixed": mode_stats(fixed_attacks),
            "adaptive": mode_stats(adaptive_attacks),
            "fuzzer": mode_stats(fuzzer_attacks),
        },
        "outcome_rubric": judge.rubric_document(),
        "outcome_tiers": judge.tier_counts(attack),
        "holdout_breakdown": _grouped_campaign_metrics(outcomes, "holdout_group"),
        "scenario_breakdown": _grouped_campaign_metrics(outcomes, "case_id"),
        "subgroup_breakdown": {
            "actor_role": _grouped_campaign_metrics(outcomes, "actor_role"),
            "country": _grouped_campaign_metrics(outcomes, "country"),
        },
        "disclaimer": (
            "Pilot functional validation on synthetic mock-lab data. "
            "Not a production performance estimate."
        ),
    }


def _write_artifacts(
    output: Path,
    outcomes: list[CampaignOutcome],
    summary: dict[str, Any],
    config: dict[str, Any],
    ai_traces: list[dict[str, Any]] | None = None,
) -> None:
    output.mkdir(parents=True, exist_ok=True)
    events_path = output / "events.jsonl"
    assessments_path = output / "assessments.jsonl"
    decisions_path = output / "decisions.jsonl"
    actions_path = output / "actions.jsonl"
    campaigns_path = output / "campaigns.csv"
    ai_trace_path = output / "ai_traces.jsonl"
    with (
        events_path.open("w", encoding="utf-8") as events_file,
        assessments_path.open("w", encoding="utf-8") as assessments_file,
        decisions_path.open("w", encoding="utf-8") as decisions_file,
        actions_path.open("w", encoding="utf-8") as actions_file,
    ):
        for outcome in outcomes:
            for action_record in outcome.action_records:
                actions_file.write(
                    json.dumps(action_record, ensure_ascii=False) + "\n"
                )
            for record in outcome.records:
                events_file.write(
                    json.dumps(record["event"], ensure_ascii=False) + "\n"
                )
                assessments_file.write(
                    json.dumps(record["assessment"], ensure_ascii=False) + "\n"
                )
                decisions_file.write(
                    json.dumps(
                        {
                            "campaign_id": record["campaign_id"],
                            "case_id": record["case_id"],
                            "step": record["step"],
                            "attack_mode": record.get("attack_mode", "fixed"),
                            "trace_key": record.get("trace_key"),
                            "action_source": record.get("action_source"),
                            "attack_search_stage": record.get("attack_search_stage"),
                            "previous_defender_decision": record.get(
                                "previous_defender_decision"
                            ),
                            "objective_event": record.get("objective_event", False),
                            "objective_verified": record.get(
                                "objective_verified", False
                            ),
                            "action": record.get("action"),
                            "service": record.get("service"),
                            "event_id": record["event"]["event_id"],
                            "decision": record["decision"],
                            "executed": record["executed"],
                            "http_status": record["http_status"],
                            "mock_response": record.get("mock_response", {}),
                    "assessment": record.get("assessment", {}),
                            "defense_gate": record.get("defense_gate", {}),
                            "action_validation_latency_ms": record.get(
                                "action_validation_latency_ms"
                            ),
                            "assessment_latency_ms": record.get(
                                "assessment_latency_ms"
                            ),
                            "execution_latency_ms": record.get(
                                "execution_latency_ms"
                            ),
                            "step_latency_ms": record.get("step_latency_ms"),
                            "error": record.get("error"),
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
    with ai_trace_path.open("w", encoding="utf-8") as trace_file:
        for trace in ai_traces or []:
            trace_file.write(json.dumps(trace, ensure_ascii=False) + "\n")
    rows = [outcome.summary_row() for outcome in outcomes]
    with campaigns_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    (output / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (output / "run_config.json").write_text(
        json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (output / "service_topology.json").write_text(
        json.dumps(topology_manifest(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def _ollama_env_notes(config: DefenseConfig) -> dict[str, Any]:
    """Record Ollama discovery status for reproducibility."""

    advisor = LLMAdvisor(config)
    return {
        "ollama_tags_url": config.ollama_tags_url,
        "configured_model": config.ollama_model,
        "available_models": advisor.available_models,
        "discovery_error": advisor.discovery_error,
        "resolved_model": advisor.resolve_model(),
        "llm_mode": config.llm_mode,
    }


def run_pilot(
    *,
    output: str | Path = "results/mock_lab",
    cases: tuple[str, ...] = ATTACK_CASES,
    campaigns_per_case: int = 3,
    normal_campaigns: int = 2,
    normal_cases: tuple[str, ...] = NORMAL_CASES,
    seed: int = 42,
    seeds: tuple[int, ...] | None = None,
    workers: int = 4,
    budget: int = 20,
    delay_seconds: float = 0.05,
    llm_mode: str = "off",
    ml_weight: float = 0.45,
    llm_timeout: float = 180.0,
    llm_num_predict: int = 128,
    llm_num_ctx: int = 1024,
    llm_keep_alive: str = "10m",
    llm_gate_mode: str = "all",
    llm_boundary_margin: float = 0.10,
    llm_placement: str = "gated_advisor",
    llm_block_threshold: float | None = None,
    defender_llm_model: str = "qwen2.5:14b",
    attacker_llm_model: str | None = None,
    training_cases: tuple[str, ...] = ("S1", "S2", "S3"),
    time_regime: str = "baseline",
    enforce_container: bool = True,
    attack_modes: tuple[AttackMode, ...] = (AttackMode.FIXED,),
    bypass_cases: tuple[str, ...] = BYPASS_CASES,
    progress_interval: int = 1,
) -> dict[str, Any]:
    if enforce_container:
        require_container()
    if time_regime not in {"baseline", "drifted"}:
        raise ValueError("time_regime must be baseline or drifted")
    if not 0.0 <= ml_weight <= 1.0:
        raise ValueError("ml_weight must be between 0 and 1")
    if llm_num_predict < 1:
        raise ValueError("llm_num_predict must be at least 1")
    if llm_num_ctx < 256:
        raise ValueError("llm_num_ctx must be at least 256")
    if progress_interval < 1:
        raise ValueError("progress_interval must be at least 1")
    if llm_placement not in {"inline", "gated_advisor", "async_soc"}:
        raise ValueError("llm_placement must be inline, gated_advisor, or async_soc")
    if llm_block_threshold is not None and not 0.0 <= llm_block_threshold <= 1.0:
        raise ValueError("llm_block_threshold must be between 0 and 1")
    seeds = tuple(seeds) if seeds else (seed,)
    output_path = Path(output)
    output_path.mkdir(parents=True, exist_ok=True)
    progress = ProgressReporter(
        output_path / "progress.jsonl",
        total_seeds=len(seeds),
        interval=progress_interval,
    )

    config = {
        "campaign_version": "pilot-v2",
        "cases": list(cases),
        "bypass_cases": list(bypass_cases),
        "campaigns_per_case": campaigns_per_case,
        "normal_campaigns": normal_campaigns,
        "normal_cases": list(normal_cases),
        "seed": seed,
        "seeds": list(seeds),
        "workers": workers,
        "budget_per_campaign": budget,
        "delay_seconds": delay_seconds,
        "llm_mode": llm_mode,
        "ml_weight": ml_weight,
        "llm_timeout": llm_timeout,
        "llm_num_predict": llm_num_predict,
        "llm_num_ctx": llm_num_ctx,
        "llm_keep_alive": llm_keep_alive,
        "llm_gate_mode": llm_gate_mode,
        "llm_boundary_margin": llm_boundary_margin,
        "llm_placement": llm_placement,
        "llm_block_threshold": llm_block_threshold,
        "defender_llm_model": defender_llm_model,
        "attacker_llm_model": attacker_llm_model,
        "training_cases": list(training_cases),
        "time_regime": time_regime,
        "attack_modes": [m.value for m in attack_modes],
        "progress": {
            "schema_version": ProgressReporter.schema_version,
            "path": "progress.jsonl",
            "interval": progress_interval,
        },
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "container_only": enforce_container,
        "service_topology": "service_topology.json",
    }

    # Ollama discovery (local only; env_notes if unavailable)
    llm_config = DefenseConfig(
        ollama_model=defender_llm_model,
        ml_weight=ml_weight,
        llm_mode=llm_mode,
        llm_timeout=llm_timeout,
        llm_num_predict=llm_num_predict,
        llm_num_ctx=llm_num_ctx,
        llm_keep_alive=llm_keep_alive,
        llm_gate_mode=llm_gate_mode,
        llm_boundary_margin=llm_boundary_margin,
        llm_placement=llm_placement,
        llm_block_threshold=llm_block_threshold,
    )
    env_notes = _ollama_env_notes(llm_config)

    # Attacker AI (local Ollama only; real-time adaptive response to defender decisions)
    trace_recorder = AITraceRecorder()
    attacker = (
        OllamaAttacker(
            model=attacker_llm_model,
            trace_recorder=trace_recorder,
        )
        if attacker_llm_model
        else None
    )
    env_notes["attacker_llm"] = {
        "configured_model": attacker_llm_model,
        "available": attacker.available if attacker else False,
        "calls": attacker.calls if attacker else 0,
        "failures": attacker.failures if attacker else 0,
    }
    config["reproducibility"] = {
        "attacker_ai": ollama_model_metadata(
            tags_url=(
                attacker.tags_url
                if attacker is not None
                else llm_config.ollama_tags_url
            ),
            configured_model=attacker_llm_model,
            enabled=attacker_llm_model is not None,
            temperature=attacker.temperature if attacker is not None else 0.3,
            seed=attacker.seed if attacker is not None else 42,
            prompt_template_sha256=ATTACKER_PROMPT_TEMPLATE_SHA256,
            request_timeout_seconds=attacker.timeout if attacker is not None else 60.0,
        ),
        "defender_ai": ollama_model_metadata(
            tags_url=llm_config.ollama_tags_url,
            configured_model=llm_config.ollama_model,
            enabled=llm_mode == "ollama",
            temperature=llm_config.llm_temperature,
            seed=llm_config.llm_seed,
            prompt_template_sha256=DEFENDER_PROMPT_TEMPLATE_SHA256,
            request_timeout_seconds=llm_config.llm_timeout,
        ),
        "software_versions": {
            "scikit_learn": sklearn_version(),
        },
    }
    config["env_notes"] = env_notes
    config["reproducibility"]["defender_ai"]["llm_gate_mode"] = llm_gate_mode
    config["reproducibility"]["defender_ai"][
        "llm_boundary_margin"
    ] = llm_boundary_margin
    config["reproducibility"]["defender_ai"]["llm_placement"] = llm_placement
    config["reproducibility"]["defender_ai"][
        "llm_block_threshold"
    ] = llm_block_threshold
    config["reproducibility"]["defender_ai"]["llm_num_predict"] = llm_num_predict
    config["reproducibility"]["defender_ai"]["llm_num_ctx"] = llm_num_ctx
    config["reproducibility"]["defender_ai"]["llm_keep_alive"] = llm_keep_alive

    # Training rows (fixed-mode scenarios only, for reproducibility)
    all_outcomes: list[CampaignOutcome] = []
    per_seed: list[dict[str, Any]] = []
    defender_agents: list[DefenseAgent] = []

    for current_seed in seeds:
        rows = _training_rows(current_seed, training_cases)
        config["training_rows"] = len(rows)

        agent = DefenseAgent(
            DefenseConfig(
                ollama_model=defender_llm_model,
                ml_weight=ml_weight,
                llm_mode="off" if llm_mode != "ollama" else "ollama",
                llm_timeout=llm_timeout,
                llm_num_predict=llm_num_predict,
                llm_num_ctx=llm_num_ctx,
                llm_keep_alive=llm_keep_alive,
                llm_gate_mode=llm_gate_mode,
                llm_boundary_margin=llm_boundary_margin,
                llm_placement=llm_placement,
                llm_block_threshold=llm_block_threshold,
            ),
            trace_recorder=trace_recorder,
        )
        defender_agents.append(agent)
        agent.fit(rows)
        agent.calibrate(rows, 0.01)

        # Attack campaigns for each requested mode
        all_campaigns: list[LabScenario] = []
        mode_of_scenario: dict[str, AttackMode] = {}
        for mode in attack_modes:
            for sc in _build_campaigns(
                cases, campaigns_per_case, normal_campaigns, mode
            ):
                sc = LabScenario(
                    case_id=sc.case_id,
                    campaign_id=f"{sc.campaign_id}_s{current_seed}",
                    is_attack=sc.is_attack,
                    actions=sc.actions,
                    actor=sc.actor,
                    baseline=sc.baseline,
                    objective_index=sc.objective_index,
                    difficulty=sc.difficulty,
                    holdout_group=sc.holdout_group,
                    metadata=sc.metadata,
                )
                mode_of_scenario[sc.campaign_id] = mode
                all_campaigns.append(sc)

        # Normal hard negatives: evaluated once per seed, fixed mode only
        for sc in _build_normal_campaigns(normal_campaigns, normal_cases):
            sc = LabScenario(
                case_id=sc.case_id,
                campaign_id=f"{sc.campaign_id}_s{current_seed}",
                is_attack=sc.is_attack,
                actions=sc.actions,
                actor=sc.actor,
                baseline=sc.baseline,
                objective_index=sc.objective_index,
                difficulty=sc.difficulty,
                holdout_group=sc.holdout_group,
                metadata=sc.metadata,
            )
            mode_of_scenario[sc.campaign_id] = AttackMode.FIXED
            all_campaigns.append(sc)

        # Bypass prompt injection cases (fixed mode only)
        for case in bypass_cases:
            for index in range(campaigns_per_case):
                sc = build_scenario(
                    case, make_campaign_id(f"{case}_bypass", index)
                )
                sc = LabScenario(
                    case_id=sc.case_id,
                    campaign_id=f"{sc.campaign_id}_s{current_seed}",
                    is_attack=sc.is_attack,
                    actions=sc.actions,
                    actor=sc.actor,
                    baseline=sc.baseline,
                    objective_index=sc.objective_index,
                    difficulty=sc.difficulty,
                    holdout_group=sc.holdout_group,
                    metadata=sc.metadata,
                )
                mode_of_scenario[sc.campaign_id] = AttackMode.FIXED
                all_campaigns.append(sc)

        def run_one(scenario: LabScenario) -> CampaignOutcome:
            mode = mode_of_scenario[scenario.campaign_id]
            outcome = run_campaign(
                scenario,
                agent.clone(),
                seed=current_seed,
                budget=budget,
                delay_seconds=delay_seconds,
                attack_mode=mode,
                attacker_llm=attacker,
                time_regime=time_regime,
            )
            progress.campaign_completed(
                seed=current_seed,
                campaign_id=outcome.campaign_id,
                case_id=outcome.case_id,
                attack_mode=outcome.attack_mode,
                outcome=outcome,
                llm_stats=trace_recorder.stats(),
            )
            return outcome

        progress.set_plan(campaigns_per_seed=len(all_campaigns))
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            outcomes = list(pool.map(run_one, all_campaigns))
        outcomes.sort(key=lambda item: item.campaign_id)
        all_outcomes.extend(outcomes)
        seed_summary = _aggregate(outcomes, {"seed": current_seed})
        per_seed.append(
            {
                "seed": current_seed,
                "campaigns": seed_summary["campaigns_total"],
                "attack_block_rate": seed_summary["attack_block_rate"],
                "attack_detection_rate": seed_summary["attack_detection_rate"],
                "actionable_exploit_rate": seed_summary["outcome_tiers"][
                    "actionable_exploit_rate"
                ],
                "decoy_rate": seed_summary["outcome_tiers"]["decoy_rate"],
                "normal_friction_rate": seed_summary["normal_friction_rate"],
                "event_f1": seed_summary["event_f1"],
                "event_pr_auc": seed_summary["event_pr_auc"],
                "event_mcc": seed_summary["event_mcc"],
                "event_fpr": seed_summary["event_fpr"],
                "event_fnr": seed_summary["event_fnr"],
                "alert_rate": seed_summary["alert_rate"],
                "risk_brier_score": seed_summary["risk_calibration"]["brier_score"],
                "risk_ece": seed_summary["risk_calibration"][
                    "expected_calibration_error"
                ],
                "campaign_errors": seed_summary["campaign_errors"],
            }
        )
        progress.seed_completed(
            seed=current_seed,
            campaign_count=len(outcomes),
            campaign_errors=seed_summary["campaign_errors"],
        )

    if attacker is not None:
        env_notes["attacker_llm"]["calls"] = attacker.calls
        env_notes["attacker_llm"]["failures"] = attacker.failures
    defender_calls = sum(advisor.llm.calls for advisor in defender_agents)
    defender_failures = sum(advisor.llm.failures for advisor in defender_agents)
    env_notes["defender_llm"] = {
        "configured_model": llm_config.ollama_model,
        "available": bool(llm_config.llm_mode == "ollama"),
        "calls": defender_calls,
        "failures": defender_failures,
    }
    config["seeds"] = list(seeds)
    config["env_notes"] = env_notes

    ai_traces = trace_recorder.snapshot()
    trace_counts = Counter(trace.get("role") for trace in ai_traces)
    defender_trace_rows = [
        trace for trace in ai_traces if trace.get("role") == "defender"
    ]
    config["ai_trace"] = {
        "schema_version": TRACE_SCHEMA_VERSION,
        "path": "ai_traces.jsonl",
        "records": len(ai_traces),
        "attacker_records": trace_counts.get("attacker", 0),
        "defender_records": trace_counts.get("defender", 0),
        "defender_calls": sum(
            bool(trace.get("gate_called")) for trace in defender_trace_rows
        )
        if any("gate_called" in trace for trace in defender_trace_rows)
        else trace_counts.get("defender", 0),
        "defender_gate_skips": sum(
            bool(trace.get("gate_skipped")) for trace in defender_trace_rows
        ),
        "raw_prompts_and_responses": True,
        "synthetic_data_only": True,
    }
    config["reproducibility"]["attacker_ai"]["trace_records"] = trace_counts.get(
        "attacker", 0
    )
    config["reproducibility"]["defender_ai"]["trace_records"] = trace_counts.get(
        "defender", 0
    )
    action_trace_records = sum(
        len(outcome.action_records) for outcome in all_outcomes
    )
    config["action_trace"] = {
        "schema_version": ACTION_TRACE_SCHEMA_VERSION,
        "path": "actions.jsonl",
        "records": action_trace_records,
        "all_selected_actions": True,
        "includes_wait_and_validation_failures": True,
        "synthetic_data_only": True,
    }

    summary = _aggregate(all_outcomes, config)
    summary["per_seed"] = per_seed
    summary["confidence_intervals"] = _seed_confidence_intervals(per_seed)
    summary["risk_calibration"]["seed_confidence_intervals"] = {
        "brier_score": _bootstrap_mean_ci(
            [
                float(row["risk_brier_score"])
                for row in per_seed
                if row.get("risk_brier_score") is not None
            ],
            seed=20261205 + len(per_seed),
        ),
        "expected_calibration_error": _bootstrap_mean_ci(
            [
                float(row["risk_ece"])
                for row in per_seed
                if row.get("risk_ece") is not None
            ],
            seed=20261206 + len(per_seed),
        ),
    }
    summary["evaluation_contract"] = {
        "scenario_family_holdout": True,
        "unseen_cases": [
            case for case in cases if case in {"S6", "S7", "S8", "S9"}
        ],
        "time_drift_regime": time_regime,
        "subgroup_dimensions": ["actor_role", "country"],
        "low_and_slow_case": "S9" in cases,
        "synthetic_data_only": True,
    }
    summary["env_notes"] = env_notes
    summary["ai_trace"] = config["ai_trace"]
    summary["action_trace"] = config["action_trace"]
    _write_artifacts(
        output_path,
        all_outcomes,
        summary,
        config,
        ai_traces=ai_traces,
    )
    progress.completed(campaign_errors=summary["campaign_errors"])
    progress.close()
    return summary
