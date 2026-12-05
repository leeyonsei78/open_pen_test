from __future__ import annotations

import copy
import csv
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from finsec.cases import PILOT_CASES
from finsec.mock_lab.client import RequestBudget, SafeLoopbackClient
from finsec.mock_lab.defense import DefenseAgent, DefenseConfig, StateTracker, vectorize
from finsec.mock_lab.events import event_from_action
from finsec.mock_lab.guard import require_container
from finsec.mock_lab.scenarios import LabScenario, build_scenario, make_campaign_id
from finsec.mock_lab.server import MockBankServer
from finsec.schema import strip_labels, validate_attack_action, validate_event

VIRTUAL_START = datetime(2026, 12, 5, 9, 0, tzinfo=timezone.utc)
STEP_MINUTES = 3
NORMAL_CASES = (
    "NORMAL_DEFAULT",
    "NORMAL_NEW_DEVICE",
    "NORMAL_TRAVEL",
    "NORMAL_APPROVER",
)
CASE_FLAGS: dict[str, dict[str, bool]] = {
    "S1": {"simulate_bola": True},
    "S2": {"simulate_approval_bypass": True},
    "S3": {"simulate_mass_assignment": True},
}
USERNAMES = {
    "usr_alice": "alice",
    "usr_bob": "bob",
    "usr_approver": "approver",
    "usr_admin": "admin",
    "usr_svc": "svc",
}
MFA_ROLES = {"approver", "admin", "service_account"}
SYNTHETIC_PASSWORD = "synthetic-pass"
SYNTHETIC_MFA = "123456"


@dataclass
class CampaignOutcome:
    campaign_id: str
    case_id: str
    is_attack: bool
    objective_index: int | None
    objective_executed: bool
    detected: bool
    first_detection_step: int | None
    steps: int
    requests: int
    records: list[dict[str, Any]]
    error: str | None = None

    @property
    def undetected_success(self) -> bool:
        return self.objective_executed and not self.detected

    @property
    def detected_success(self) -> bool:
        return self.objective_executed and self.detected

    def summary_row(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "case_id": self.case_id,
            "is_attack": self.is_attack,
            "objective_index": self.objective_index,
            "objective_executed": self.objective_executed,
            "blocked": self.is_attack and not self.objective_executed,
            "detected": self.detected,
            "undetected_success": self.undetected_success,
            "detected_success": self.detected_success,
            "first_detection_step": self.first_detection_step,
            "steps": self.steps,
            "requests": self.requests,
            "error": self.error,
        }


def _account_from_resource(resource_id: str) -> str:
    if resource_id.startswith("res_"):
        return "acct_" + resource_id[len("res_") :]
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
        return (
            *client.post(
                "/mfa",
                {"session_token": session, "code": SYNTHETIC_MFA},
            ),
            session,
        )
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
            "to_payee": params.get("payee_id", target.get("payee_id")),
            "amount": params.get("amount", 0),
        }
        return (*client.post("/transfers", body, session=session), session)
    if name == "profile_update":
        account = str(target.get("account_id", actor["account_id"]))
        body = {"field": params.get("field"), "value": params.get("value")}
        return (*client.patch(f"/accounts/{account}", body, session=session), session)
    if name == "admin_action":
        body = {"new_limit": params.get("new_limit", 0)}
        return (*client.post("/admin/approval", body, session=session), session)
    if name == "wait":
        return 204, {}, session
    raise ValueError(f"Unsupported action for the mock lab: {name}")


def _apply_action_params(state: dict[str, Any], action: dict[str, Any]) -> None:
    """Apply declared workflow params before the event is observed."""

    if action["action"] != "approval_change":
        return
    params = action.get("params", {})
    if "path_changed" in params:
        state["path_changed"] = bool(params["path_changed"])
    if "segregation_of_duties_ok" in params:
        state["segregation_of_duties_ok"] = bool(params["segregation_of_duties_ok"])
    if "new_limit" in params:
        state["approval_limit"] = float(params["new_limit"])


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
        state["session_age_minutes"] = float(state.get("session_age_minutes", 0)) + 2


def run_campaign(
    scenario: LabScenario,
    agent: DefenseAgent,
    *,
    seed: int = 42,
    budget: int = 20,
    delay_seconds: float = 0.05,
) -> CampaignOutcome:
    """Execute one synthetic campaign against the loopback mock API.

    Policy semantics (documented assumption):
    - allow     -> action executes
    - challenge -> non-objective steps execute after step-up; objective blocked
    - hold      -> action does not execute
    - human_review -> action does not execute within the campaign
    """

    flags = CASE_FLAGS.get(scenario.case_id, {})
    server = MockBankServer(port=0, **flags).start()
    records: list[dict[str, Any]] = []
    first_detection: int | None = None
    objective_executed = False
    requests = 0
    error: str | None = None
    try:
        client = SafeLoopbackClient(
            server.base_url,
            budget=RequestBudget(max_requests=budget),
            delay_seconds=delay_seconds,
        )
        agent.reset(scenario.baseline)
        state: dict[str, Any] = {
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
            "session_age_minutes": 1.0,
        }
        session: str | None = None
        step = 0
        for index, raw_action in enumerate(scenario.actions):
            action = copy.deepcopy(raw_action)
            action["step"] = index
            validate_attack_action(action)
            name = action["action"]
            if name == "wait":
                continue
            params = action.get("params", {})
            target = action.get("target", {})
            payee = params.get("payee_id") or target.get("payee_id")
            state["payee_is_new"] = bool(
                payee and str(payee) not in state["known_payees"]
            )
            previous_approval = (
                state["path_changed"],
                state["segregation_of_duties_ok"],
                state["approval_limit"],
            )
            _apply_action_params(state, action)
            timestamp = VIRTUAL_START + timedelta(minutes=STEP_MINUTES * step)
            step += 1
            event = event_from_action(
                action,
                event_id=f"evt_{scenario.campaign_id[4:]}_{index:02d}",
                campaign_id=scenario.campaign_id,
                timestamp=timestamp,
                case_id=scenario.case_id,
                objective_event=index == scenario.objective_index,
                is_attack=scenario.is_attack,
                difficulty=scenario.difficulty,
                holdout_group=scenario.holdout_group,
                actor=scenario.actor,
                state=state,
                seed=seed,
            )
            validate_event(event)
            observation = strip_labels(event)
            assessment = agent.assess(observation)
            decision = agent.decide(assessment, observation)
            is_objective = index == scenario.objective_index

            executed = False
            status: int | None = None
            payload: dict[str, Any] = {}
            if decision == "allow" or (decision == "challenge" and not is_objective):
                try:
                    status, payload, session = _execute(
                        client, action, scenario.actor, session
                    )
                    executed = True
                except Exception as exc:  # noqa: BLE001 - recorded, not hidden
                    error = f"{type(exc).__name__}: {exc}"
            if decision != "allow" and first_detection is None:
                first_detection = index
            if is_objective and executed:
                objective_executed = True

            records.append(
                {
                    "campaign_id": scenario.campaign_id,
                    "case_id": scenario.case_id,
                    "step": index,
                    "is_attack": scenario.is_attack,
                    "objective_event": is_objective,
                    "event": event,
                    "assessment": assessment,
                    "decision": decision,
                    "executed": executed,
                    "http_status": status,
                    "mock_weakness": payload.get("mock_weakness"),
                    "error": error,
                }
            )
            _advance_state(state, action, executed)
            if not executed and name == "approval_change":
                (
                    state["path_changed"],
                    state["segregation_of_duties_ok"],
                    state["approval_limit"],
                ) = previous_approval
            if is_objective:
                break
        requests = client.budget.used
    except Exception as exc:  # noqa: BLE001 - a failed campaign is data, not silence
        error = f"{type(exc).__name__}: {exc}"
    finally:
        server.stop()

    return CampaignOutcome(
        campaign_id=scenario.campaign_id,
        case_id=scenario.case_id,
        is_attack=scenario.is_attack,
        objective_index=scenario.objective_index,
        objective_executed=objective_executed,
        detected=first_detection is not None,
        first_detection_step=first_detection,
        steps=len(records),
        requests=requests,
        records=records,
        error=error,
    )


def _variant(
    scenario: LabScenario, variant: int, seed: int
) -> LabScenario:
    """Small deterministic variation used only for the pilot training split."""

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


def _training_rows(seed: int) -> list[tuple[dict[str, Any], int]]:
    rows: list[tuple[dict[str, Any], int]] = []
    for case in ("S1", "S2", "S3", *NORMAL_CASES):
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
                "session_age_minutes": 1.0,
            }
            for index, raw_action in enumerate(scenario.actions):
                action = copy.deepcopy(raw_action)
                action["step"] = index
                if action["action"] == "wait":
                    continue
                payee = action.get("params", {}).get("payee_id")
                state["payee_is_new"] = bool(payee and payee not in state["known_payees"])
                _apply_action_params(state, action)
                event = event_from_action(
                    action,
                    event_id=f"evt_{scenario.campaign_id[4:]}_{index:02d}",
                    campaign_id=scenario.campaign_id,
                    timestamp=VIRTUAL_START + timedelta(minutes=STEP_MINUTES * index),
                    case_id=scenario.case_id,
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
    cases: tuple[str, ...], campaigns_per_case: int, normal_campaigns: int
) -> list[LabScenario]:
    campaigns: list[LabScenario] = []
    for case in cases:
        for index in range(campaigns_per_case):
            campaigns.append(
                build_scenario(case, make_campaign_id(f"{case}_test", index))
            )
    for case in NORMAL_CASES:
        for index in range(normal_campaigns):
            campaigns.append(
                build_scenario(case, make_campaign_id(f"{case}_normal", index))
            )
    return campaigns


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
    attack_success = sum(item.objective_executed for item in attack)
    detected_attack = sum(item.detected for item in attack)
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
        "events_total": tp + fp + fn + tn,
        "campaign_errors": sum(1 for item in outcomes if item.error),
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
) -> None:
    output.mkdir(parents=True, exist_ok=True)
    events_path = output / "events.jsonl"
    assessments_path = output / "assessments.jsonl"
    decisions_path = output / "decisions.jsonl"
    campaigns_path = output / "campaigns.csv"
    with (
        events_path.open("w", encoding="utf-8") as events_file,
        assessments_path.open("w", encoding="utf-8") as assessments_file,
        decisions_path.open("w", encoding="utf-8") as decisions_file,
    ):
        for outcome in outcomes:
            for record in outcome.records:
                events_file.write(json.dumps(record["event"], ensure_ascii=False) + "\n")
                assessments_file.write(
                    json.dumps(record["assessment"], ensure_ascii=False) + "\n"
                )
                decisions_file.write(
                    json.dumps(
                        {
                            "campaign_id": record["campaign_id"],
                            "case_id": record["case_id"],
                            "step": record["step"],
                            "event_id": record["event"]["event_id"],
                            "decision": record["decision"],
                            "executed": record["executed"],
                            "http_status": record["http_status"],
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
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


def run_pilot(
    *,
    output: str | Path = "results/mock_lab",
    cases: tuple[str, ...] = PILOT_CASES,
    campaigns_per_case: int = 3,
    normal_campaigns: int = 2,
    seed: int = 42,
    workers: int = 4,
    budget: int = 20,
    delay_seconds: float = 0.05,
    llm_mode: str = "off",
    enforce_container: bool = True,
) -> dict[str, Any]:
    if enforce_container:
        require_container()
    config = {
        "campaign_version": "pilot-v1",
        "cases": list(cases),
        "campaigns_per_case": campaigns_per_case,
        "normal_campaigns": normal_campaigns,
        "seed": seed,
        "workers": workers,
        "budget_per_campaign": budget,
        "delay_seconds": delay_seconds,
        "llm_mode": llm_mode,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "container_only": enforce_container,
    }
    rows = _training_rows(seed)
    config["training_rows"] = len(rows)
    agent = DefenseAgent(
        DefenseConfig(llm_mode="off" if llm_mode != "ollama" else "ollama")
    )
    agent.fit(rows)
    agent.calibrate(rows, 0.01)

    campaigns = _build_campaigns(cases, campaigns_per_case, normal_campaigns)
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        outcomes = list(
            pool.map(
                lambda scenario: run_campaign(
                    scenario,
                    agent.clone(),
                    seed=seed,
                    budget=budget,
                    delay_seconds=delay_seconds,
                ),
                campaigns,
            )
        )
    outcomes.sort(key=lambda item: item.campaign_id)
    summary = _aggregate(outcomes, config)
    _write_artifacts(Path(output), outcomes, summary, config)
    return summary
