"""Attacker-side driver for the two-machine split deployment.

Runs on the attacker machine. It plans each campaign with the same
:class:`~finsec.mock_lab.runner.AttackPlanner` the single-machine runner uses
(rule-based adaptive/fuzzer by default, an optional local attacker LLM), and
sends each schema-bound abstract action to the one gateway address it was
given. It sees only the defender decision and whether the action executed.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from finsec.mock_lab.ai_trace import AITraceRecorder
from finsec.mock_lab.attacker_llm import (
    ATTACKER_PROMPT_TEMPLATE_SHA256,
    OllamaAttacker,
)
from finsec.mock_lab.guard import require_container
from finsec.mock_lab.runner import (
    ATTACK_CASES,
    BYPASS_CASES,
    NORMAL_CASES,
    AttackMode,
    AttackPlanner,
    _build_campaigns,
)
from finsec.mock_lab.scenarios import LabScenario, build_scenario, make_campaign_id
from finsec.mock_lab.split import protocol
from finsec.mock_lab.split.netpolicy import (
    TOKEN_ENV,
    TOKEN_HEADER,
    SplitPolicyError,
    TargetPolicy,
    build_target_policy,
)


class SplitTransportError(RuntimeError):
    """The gateway could not be reached or answered with an error."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class SplitGatewayClient:
    """HTTP client that can only reach the one configured gateway.

    The URL is always built from the policy's host and port plus a fixed
    protocol path; environment proxies and redirects are ignored.
    """

    def __init__(self, policy: TargetPolicy, *, timeout: float = 900.0) -> None:
        self.policy = policy
        self.timeout = float(timeout)
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect()
        )

    def _url(self, path: str) -> str:
        if path != protocol.PATH_HEALTH and path not in protocol.POST_PATHS:
            raise SplitPolicyError(f"path not in the split protocol: {path}")
        return f"{self.policy.base_url}{path}"

    def _request(self, path: str, body: dict[str, Any] | None) -> dict[str, Any]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            self._url(path),
            data=data,
            method="GET" if body is None else "POST",
            headers={"Content-Type": "application/json"},
        )
        if self.policy.token:
            request.add_header(TOKEN_HEADER, self.policy.token)
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                payload = json.loads(response.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            try:
                detail = json.loads(exc.read().decode("utf-8") or "{}").get("error")
            except (json.JSONDecodeError, OSError, AttributeError):
                detail = None
            raise SplitTransportError(f"HTTP {exc.code} on {path}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise SplitTransportError(f"{type(exc).__name__} on {path}: {exc}") from exc
        if not isinstance(payload, dict):
            raise SplitTransportError(f"non-object answer on {path}")
        return payload

    def health(self) -> dict[str, Any]:
        return self._request(protocol.PATH_HEALTH, None)

    def post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._request(path, body)


@dataclass(frozen=True)
class CampaignPlan:
    """One campaign: the gateway rebuilds the same scenario from these fields."""

    seed: int
    case_id: str
    base_campaign_id: str
    attack_mode: AttackMode

    @property
    def campaign_id(self) -> str:
        return f"{self.base_campaign_id}_s{self.seed}"


def build_run_plan(
    seed: int,
    *,
    cases: tuple[str, ...],
    campaigns_per_case: int,
    normal_campaigns: int,
    normal_cases: tuple[str, ...],
    attack_modes: tuple[AttackMode, ...],
    bypass_cases: tuple[str, ...],
) -> list[CampaignPlan]:
    """Same campaign list, ids and modes as ``run_pilot`` builds for one seed."""

    plans: list[CampaignPlan] = []
    for mode in attack_modes:
        for sc in _build_campaigns(cases, campaigns_per_case, normal_campaigns, mode):
            plans.append(CampaignPlan(seed, sc.case_id, sc.campaign_id, mode))
    # Same order and ids as _build_normal_campaigns; the scenario's own
    # case_id is the generic "NORMAL", so keep the requested case name here.
    for case in normal_cases:
        for index in range(normal_campaigns):
            plans.append(
                CampaignPlan(
                    seed,
                    case,
                    make_campaign_id(f"{case}_normal", index),
                    AttackMode.FIXED,
                )
            )
    for case in bypass_cases:
        for index in range(campaigns_per_case):
            plans.append(
                CampaignPlan(
                    seed,
                    case,
                    make_campaign_id(f"{case}_bypass", index),
                    AttackMode.FIXED,
                )
            )
    return plans


def _scenario_for(plan: CampaignPlan) -> LabScenario:
    built = build_scenario(plan.case_id, plan.base_campaign_id)
    return LabScenario(
        case_id=built.case_id,
        campaign_id=plan.campaign_id,
        is_attack=built.is_attack,
        actions=built.actions,
        actor=built.actor,
        baseline=built.baseline,
        objective_index=built.objective_index,
        difficulty=built.difficulty,
        holdout_group=built.holdout_group,
        metadata=built.metadata,
    )


class _ActionLog:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = path.open("w", encoding="utf-8", buffering=1)
        self._lock = threading.Lock()

    def write(self, row: dict[str, Any]) -> None:
        with self._lock:
            self._handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    def close(self) -> None:
        with self._lock:
            self._handle.close()


def run_campaign_remote(
    client: SplitGatewayClient,
    plan: CampaignPlan,
    *,
    attacker_llm: OllamaAttacker | None = None,
    action_log: _ActionLog | None = None,
) -> dict[str, Any]:
    """Drive one campaign against the gateway; mirrors ``run_campaign``."""

    scenario = _scenario_for(plan)
    rng = random.Random(plan.seed)
    planner = AttackPlanner(scenario, plan.attack_mode, rng, attacker_llm)
    client.post(
        protocol.PATH_CAMPAIGN_START,
        {
            "seed": plan.seed,
            "case_id": plan.case_id,
            "base_campaign_id": plan.base_campaign_id,
            "attack_mode": plan.attack_mode.value,
        },
    )
    observations: list[dict[str, Any]] = []
    attacker_error: str | None = None
    completed = False
    terminated = False
    step = 0
    try:
        while True:
            next_plan = planner.next_action(step, observations)
            if next_plan is None:
                break
            sent_at = time.perf_counter()
            answer = client.post(
                protocol.PATH_CAMPAIGN_STEP,
                {
                    "campaign_id": plan.campaign_id,
                    "step": step,
                    "action": next_plan.action,
                    "meta": {
                        "is_planned_objective": next_plan.is_planned_objective,
                        "action_source": next_plan.action_source,
                        "attack_search_stage": next_plan.attack_search_stage,
                        "previous_defender_decision": next_plan.previous_defender_decision,
                    },
                },
            )
            if action_log is not None:
                action_log.write(
                    {
                        "campaign_id": plan.campaign_id,
                        "seed": plan.seed,
                        "step": step,
                        "attack_mode": plan.attack_mode.value,
                        "action_source": next_plan.action_source,
                        "action": next_plan.action,
                        "answer": answer,
                        "round_trip_ms": round((time.perf_counter() - sent_at) * 1000, 3),
                    }
                )
            if answer.get("terminated"):
                terminated = True
                break
            step += 1
            if answer.get("wait"):
                continue
            observations.append(
                {
                    "step": answer["step"],
                    "action": next_plan.action,
                    "decision": answer["decision"],
                    "executed": answer["executed"],
                }
            )
            if plan.attack_mode == AttackMode.FIXED and next_plan.is_planned_objective:
                break
        completed = not terminated
    except SplitTransportError:
        raise
    except Exception as exc:  # planner raised, as in run_campaign
        attacker_error = f"{type(exc).__name__}: {exc}"
    client.post(
        protocol.PATH_CAMPAIGN_FINISH,
        {
            "campaign_id": plan.campaign_id,
            "completed": completed,
            "fallback_count": planner.fallback_count,
            "attacker_error": attacker_error,
        },
    )
    return {
        "campaign_id": plan.campaign_id,
        "steps_sent": len(observations),
        "terminated": terminated,
        "attacker_error": attacker_error,
    }


def run_split(
    client: SplitGatewayClient,
    *,
    output: Path,
    seeds: tuple[int, ...],
    cases: tuple[str, ...] = ATTACK_CASES,
    campaigns_per_case: int = 3,
    normal_campaigns: int = 2,
    normal_cases: tuple[str, ...] = NORMAL_CASES,
    attack_modes: tuple[AttackMode, ...] = (AttackMode.FIXED,),
    bypass_cases: tuple[str, ...] = BYPASS_CASES,
    workers: int = 4,
    attacker_llm: OllamaAttacker | None = None,
    manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    health = client.health()
    if health.get("protocol") != protocol.PROTOCOL_VERSION:
        raise SplitTransportError(f"gateway speaks {health.get('protocol')!r}")
    plans_by_seed = {
        seed: build_run_plan(
            seed,
            cases=cases,
            campaigns_per_case=campaigns_per_case,
            normal_campaigns=normal_campaigns,
            normal_cases=normal_cases,
            attack_modes=attack_modes,
            bypass_cases=bypass_cases,
        )
        for seed in seeds
    }
    run_id = datetime.now(timezone.utc).strftime("split-%Y%m%dT%H%M%SZ")
    run_manifest = {
        "run_id": run_id,
        "protocol": protocol.PROTOCOL_VERSION,
        "seeds": list(seeds),
        "cases": list(cases),
        "campaigns_per_case": campaigns_per_case,
        "normal_campaigns": normal_campaigns,
        "normal_cases": list(normal_cases),
        "attack_modes": [m.value for m in attack_modes],
        "bypass_cases": list(bypass_cases),
        "workers": workers,
        "gateway": client.policy.describe(),
        "attacker_llm": {
            "configured_model": attacker_llm.configured_model if attacker_llm else None,
            "resolved_model": attacker_llm.model if attacker_llm else None,
            "available": attacker_llm.available if attacker_llm else False,
            "strict_model": attacker_llm.strict_model if attacker_llm else None,
            "prompt_template_sha256": ATTACKER_PROMPT_TEMPLATE_SHA256,
        },
        "gateway_peer_seen": health.get("peer_seen"),
        **(manifest or {}),
    }
    client.post(
        protocol.PATH_RUN_START,
        {
            "run_id": run_id,
            "seeds": list(seeds),
            "campaigns_per_seed": len(next(iter(plans_by_seed.values()))),
            "attacker_manifest": run_manifest,
        },
    )
    log = _ActionLog(output / "attacker_actions.jsonl")
    results: list[dict[str, Any]] = []
    started = time.monotonic()
    try:
        for seed in seeds:
            with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
                seed_results = list(
                    pool.map(
                        lambda p: run_campaign_remote(
                            client, p, attacker_llm=attacker_llm, action_log=log
                        ),
                        plans_by_seed[seed],
                    )
                )
            results.extend(seed_results)
            client.post(protocol.PATH_SEED_FINISH, {"seed": seed})
            print(
                f"[split-attacker] seed {seed} done: {len(seed_results)} campaigns",
                flush=True,
            )
        final = client.post(protocol.PATH_RUN_FINISH, {})
    finally:
        log.close()
    run_manifest["completed_utc"] = datetime.now(timezone.utc).isoformat()
    run_manifest["elapsed_seconds"] = round(time.monotonic() - started, 3)
    run_manifest["campaigns_sent"] = len(results)
    run_manifest["gateway_final"] = final
    if attacker_llm is not None:
        run_manifest["attacker_llm"]["calls"] = attacker_llm.calls
        run_manifest["attacker_llm"]["failures"] = attacker_llm.failures
        with (output / "attacker_ai_traces.jsonl").open("w", encoding="utf-8") as handle:
            for trace in attacker_llm.trace_recorder.snapshot():
                handle.write(json.dumps(trace, ensure_ascii=False) + "\n")
    (output / "attacker_run.json").write_text(
        json.dumps(run_manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return run_manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m finsec.mock_lab.split.attacker",
        description=(
            "Attacker-side driver for the split deployment. Talks only to the "
            "one gateway address given; loopback by default."
        ),
    )
    parser.add_argument("--gateway-host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--output", default="results/split/attacker")
    parser.add_argument("--seeds", default="42")
    parser.add_argument("--cases", default="S1,S2,S3,S4,S5")
    parser.add_argument("--bypass-cases", default="S7_BYPASS")
    parser.add_argument("--campaigns", type=int, default=3)
    parser.add_argument("--normal-campaigns", type=int, default=2)
    parser.add_argument(
        "--normal-cases",
        default="NORMAL_DEFAULT,NORMAL_NEW_DEVICE,NORMAL_TRAVEL,NORMAL_APPROVER",
    )
    parser.add_argument("--attack-modes", default="fixed,adaptive,fuzzer")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--request-timeout", type=float, default=900.0)
    parser.add_argument(
        "--attacker-llm-model",
        default=None,
        help="Optional local Ollama model on this machine; default is rule-based adaptive/fuzzer.",
    )
    parser.add_argument(
        "--attacker-ollama-url",
        default=os.environ.get("ATTACKER_OLLAMA_URL", "http://127.0.0.1:11434/api/generate"),
    )
    parser.add_argument(
        "--attacker-ollama-tags-url",
        default=os.environ.get("ATTACKER_OLLAMA_TAGS_URL", "http://127.0.0.1:11434/api/tags"),
    )
    parser.add_argument("--attacker-llm-timeout", type=float, default=120.0)
    parser.add_argument(
        "--allow-attacker-model-substitution",
        action="store_true",
        help="Allow the old behaviour of using another installed model if the named one is missing.",
    )
    return parser


def _csv(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    require_container()
    try:
        policy = build_target_policy(
            gateway_host=args.gateway_host,
            port=args.port,
            token=os.environ.get(TOKEN_ENV) or None,
        )
    except SplitPolicyError as exc:
        raise SystemExit(f"network policy refused: {exc}") from exc
    attacker = None
    if args.attacker_llm_model:
        attacker = OllamaAttacker(
            model=args.attacker_llm_model,
            url=args.attacker_ollama_url,
            tags_url=args.attacker_ollama_tags_url,
            timeout=args.attacker_llm_timeout,
            trace_recorder=AITraceRecorder(),
            strict_model=not args.allow_attacker_model_substitution,
        )
        if not attacker.available:
            raise SystemExit(
                f"attacker model {args.attacker_llm_model!r} is not available at "
                f"{args.attacker_ollama_tags_url}"
            )
    summary = run_split(
        SplitGatewayClient(policy, timeout=args.request_timeout),
        output=Path(args.output),
        seeds=tuple(int(s) for s in _csv(args.seeds)),
        cases=_csv(args.cases),
        campaigns_per_case=args.campaigns,
        normal_campaigns=args.normal_campaigns,
        normal_cases=_csv(args.normal_cases),
        attack_modes=tuple(AttackMode(m) for m in _csv(args.attack_modes)),
        bypass_cases=_csv(args.bypass_cases),
        workers=args.workers,
        attacker_llm=attacker,
    )
    print(json.dumps({k: summary[k] for k in ("run_id", "campaigns_sent", "elapsed_seconds")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
