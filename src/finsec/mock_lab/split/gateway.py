"""Defender-side gateway for the two-machine split deployment.

Runs on the defender machine. It owns the defender gate (rules + ML, and the
local defender LLM when ``--llm-mode ollama``) and one loopback mock bank per
campaign. It listens on one address and one port and serves one peer address.
Every request must come from that peer and, outside loopback, carry the run
token. It writes the same artifact set as the single-machine runner
(campaigns.csv, events/assessments/decisions/actions JSONL, summary.json,
run_config.json, progress.jsonl), so existing analysis and the progress
monitor work unchanged.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from finsec.mock_lab.ai_trace import AITraceRecorder, TRACE_SCHEMA_VERSION
from finsec.mock_lab.defense import (
    DEFENDER_PROMPT_TEMPLATE_SHA256,
    DefenseAgent,
    DefenseConfig,
)
from finsec.mock_lab.guard import require_container
from finsec.mock_lab.reproducibility import ollama_model_metadata, sklearn_version
from finsec.mock_lab.runner import (
    ATTACK_CASES,
    BYPASS_CASES,
    NORMAL_CASES,
    AttackMode,
    CampaignOutcome,
    LabSession,
    PlannedAction,
    ProgressReporter,
    ACTION_TRACE_SCHEMA_VERSION,
    _aggregate,
    _bootstrap_mean_ci,
    _ollama_env_notes,
    _seed_confidence_intervals,
    _training_rows,
    _write_artifacts,
)
from finsec.mock_lab.scenarios import LabScenario, build_scenario
from finsec.mock_lab.split import protocol
from finsec.mock_lab.split.netpolicy import (
    TOKEN_ENV,
    TOKEN_HEADER,
    GatewayPolicy,
    SplitPolicyError,
    build_gateway_policy,
)

KNOWN_CASES = frozenset(
    ATTACK_CASES + ("S6", "S8", "S9") + BYPASS_CASES + NORMAL_CASES
)


class GatewayError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class SplitGateway:
    """State of one split run on the defender machine (thread-safe)."""

    def __init__(
        self,
        *,
        output: Path,
        defense_config: DefenseConfig,
        training_cases: tuple[str, ...] = ("S1", "S2", "S3"),
        budget: int = 20,
        delay_seconds: float = 0.05,
        time_regime: str = "baseline",
        progress_interval: int = 1,
        policy: GatewayPolicy | None = None,
    ) -> None:
        if time_regime not in {"baseline", "drifted"}:
            raise ValueError("time_regime must be baseline or drifted")
        self.output = Path(output)
        self.defense_config = defense_config
        self.training_cases = tuple(training_cases)
        self.budget = int(budget)
        self.delay_seconds = float(delay_seconds)
        self.time_regime = time_regime
        self.progress_interval = progress_interval
        self.policy = policy
        self.trace_recorder = AITraceRecorder()
        self._lock = threading.Lock()
        self._agent_locks: dict[int, threading.Lock] = {}
        self._agents: dict[int, DefenseAgent] = {}
        self._sessions: dict[str, tuple[int, LabSession]] = {}
        self._outcomes: dict[int, list[CampaignOutcome]] = {}
        self._per_seed: list[dict[str, Any]] = []
        self._seeds: list[int] = []
        self._run: dict[str, Any] | None = None
        self._progress: ProgressReporter | None = None
        self._finished = False
        self.on_run_finished: Any = None
        self.rejected_peers_path = self.output / "rejected_peers.jsonl"

    # --- run lifecycle -------------------------------------------------
    def start_run(self, body: dict[str, Any]) -> dict[str, Any]:
        seeds = body.get("seeds")
        if not isinstance(seeds, list) or not seeds or not all(
            isinstance(s, int) for s in seeds
        ):
            raise GatewayError(400, "seeds must be a non-empty list of integers")
        with self._lock:
            if self._run is not None:
                raise GatewayError(409, "a run is already active on this gateway")
            self.output.mkdir(parents=True, exist_ok=True)
            self._seeds = list(seeds)
            self._run = {
                "run_id": str(body.get("run_id", ""))[:80],
                "attacker_manifest": body.get("attacker_manifest", {}),
                "started_utc": datetime.now(timezone.utc).isoformat(),
            }
            self._progress = ProgressReporter(
                self.output / "progress.jsonl",
                total_seeds=len(seeds),
                interval=self.progress_interval,
            )
            campaigns_per_seed = body.get("campaigns_per_seed")
            if isinstance(campaigns_per_seed, int) and campaigns_per_seed > 0:
                self._progress.set_plan(campaigns_per_seed=campaigns_per_seed)
        return {"ok": True, "protocol": protocol.PROTOCOL_VERSION}

    def _require_run(self) -> None:
        if self._run is None or self._finished:
            raise GatewayError(409, "no active run")

    def _agent_for_seed(self, seed: int) -> DefenseAgent:
        with self._lock:
            if seed not in self._seeds:
                raise GatewayError(400, f"seed {seed} is not in this run")
            seed_lock = self._agent_locks.setdefault(seed, threading.Lock())
        with seed_lock:
            agent = self._agents.get(seed)
            if agent is None:
                rows = _training_rows(seed, self.training_cases)
                agent = DefenseAgent(
                    DefenseConfig(**self.defense_config.__dict__),
                    trace_recorder=self.trace_recorder,
                )
                agent.fit(rows)
                agent.calibrate(rows, 0.01)
                self._agents[seed] = agent
            return agent

    # --- campaign lifecycle --------------------------------------------
    def start_campaign(self, body: dict[str, Any]) -> dict[str, Any]:
        self._require_run()
        seed = body.get("seed")
        case_id = str(body.get("case_id", ""))
        base_id = str(body.get("base_campaign_id", ""))
        mode_value = str(body.get("attack_mode", ""))
        if not isinstance(seed, int):
            raise GatewayError(400, "seed must be an integer")
        if case_id not in KNOWN_CASES:
            raise GatewayError(400, f"unknown case_id {case_id!r}")
        try:
            mode = AttackMode(mode_value)
        except ValueError as exc:
            raise GatewayError(400, f"unknown attack_mode {mode_value!r}") from exc
        if not base_id.startswith("cmp_") or len(base_id) > 80:
            raise GatewayError(400, "base_campaign_id must look like cmp_...")
        built = build_scenario(case_id, base_id)
        scenario = LabScenario(
            case_id=built.case_id,
            campaign_id=f"{built.campaign_id}_s{seed}",
            is_attack=built.is_attack,
            actions=built.actions,
            actor=built.actor,
            baseline=built.baseline,
            objective_index=built.objective_index,
            difficulty=built.difficulty,
            holdout_group=built.holdout_group,
            metadata=built.metadata,
        )
        agent = self._agent_for_seed(seed)
        with self._lock:
            if scenario.campaign_id in self._sessions:
                raise GatewayError(409, "campaign already active")
            if any(
                o.campaign_id == scenario.campaign_id
                for o in self._outcomes.get(seed, [])
            ):
                raise GatewayError(409, "campaign already finished")
        lab = LabSession(
            scenario,
            agent.clone(),
            seed=seed,
            budget=self.budget,
            delay_seconds=self.delay_seconds,
            attack_mode=mode,
            time_regime=self.time_regime,
        )
        try:
            lab.open()
        except Exception as exc:  # pragma: no cover - mirrors runner semantics
            lab.fail(exc)
        with self._lock:
            self._sessions[scenario.campaign_id] = (seed, lab)
        return {"ok": True, "campaign_id": scenario.campaign_id}

    def _session(self, campaign_id: str) -> tuple[int, LabSession]:
        with self._lock:
            found = self._sessions.get(campaign_id)
        if found is None:
            raise GatewayError(404, "no active campaign with that id")
        return found

    def step(self, body: dict[str, Any]) -> dict[str, Any]:
        self._require_run()
        _, lab = self._session(str(body.get("campaign_id", "")))
        step = body.get("step")
        action = body.get("action")
        meta = body.get("meta") or {}
        if not isinstance(step, int) or not isinstance(action, dict):
            raise GatewayError(400, "step must be an integer and action an object")
        if lab.failed:
            return {"terminated": True, "reason": "campaign_failed"}
        plan = PlannedAction(
            action=action,
            is_planned_objective=bool(meta.get("is_planned_objective", False)),
            action_source=str(meta.get("action_source", "remote_attacker"))[:40],
            attack_search_stage=str(meta.get("attack_search_stage", "remote"))[:40],
            previous_defender_decision=(
                str(meta["previous_defender_decision"])[:20]
                if meta.get("previous_defender_decision")
                else None
            ),
        )
        try:
            record = lab.step(step, plan)
        except Exception as exc:
            lab.fail(exc)
            return {"terminated": True, "reason": "action_rejected"}
        if record is None:
            return {"wait": True, "step": step}
        return {key: record[key] for key in protocol.OBSERVATION_FIELDS}

    def finish_campaign(self, body: dict[str, Any]) -> dict[str, Any]:
        self._require_run()
        campaign_id = str(body.get("campaign_id", ""))
        seed, lab = self._session(campaign_id)
        attacker_error = body.get("attacker_error")
        if attacker_error and not lab.failed:
            # The attacker side raised (as the runner's planner would); keep
            # its "Type: message" text as the campaign error.
            lab.failed = True
            lab.error = str(attacker_error)[:200]
        if body.get("completed") and not lab.failed:
            lab.finish()
        lab.close()
        fallback = body.get("fallback_count", 0)
        outcome = lab.outcome(fallback_count=int(fallback) if isinstance(fallback, int) else 0)
        with self._lock:
            self._sessions.pop(campaign_id, None)
            self._outcomes.setdefault(seed, []).append(outcome)
        if self._progress is not None:
            self._progress.campaign_completed(
                seed=seed,
                campaign_id=outcome.campaign_id,
                case_id=outcome.case_id,
                attack_mode=outcome.attack_mode,
                outcome=outcome,
                llm_stats=self.trace_recorder.stats(),
            )
        return {"ok": True}

    def finish_seed(self, body: dict[str, Any]) -> dict[str, Any]:
        self._require_run()
        seed = body.get("seed")
        with self._lock:
            if seed not in self._seeds:
                raise GatewayError(400, "unknown seed")
            if any(s == seed for s, _ in self._sessions.values()):
                raise GatewayError(409, "campaigns of this seed are still active")
            outcomes = sorted(self._outcomes.get(seed, []), key=lambda o: o.campaign_id)
            self._outcomes[seed] = outcomes
        seed_summary = _aggregate(outcomes, {"seed": seed})
        row = {
            "seed": seed,
            "campaigns": seed_summary["campaigns_total"],
            "attack_block_rate": seed_summary["attack_block_rate"],
            "attack_detection_rate": seed_summary["attack_detection_rate"],
            "actionable_exploit_rate": seed_summary["outcome_tiers"]["actionable_exploit_rate"],
            "decoy_rate": seed_summary["outcome_tiers"]["decoy_rate"],
            "normal_friction_rate": seed_summary["normal_friction_rate"],
            "event_f1": seed_summary["event_f1"],
            "event_pr_auc": seed_summary["event_pr_auc"],
            "event_mcc": seed_summary["event_mcc"],
            "event_fpr": seed_summary["event_fpr"],
            "event_fnr": seed_summary["event_fnr"],
            "alert_rate": seed_summary["alert_rate"],
            "risk_brier_score": seed_summary["risk_calibration"]["brier_score"],
            "risk_ece": seed_summary["risk_calibration"]["expected_calibration_error"],
            "campaign_errors": seed_summary["campaign_errors"],
        }
        with self._lock:
            self._per_seed = [r for r in self._per_seed if r["seed"] != seed] + [row]
        if self._progress is not None:
            self._progress.seed_completed(
                seed=seed,
                campaign_count=len(outcomes),
                campaign_errors=seed_summary["campaign_errors"],
            )
        return {"ok": True, "campaigns": len(outcomes)}

    def finish_run(self, body: dict[str, Any]) -> dict[str, Any]:
        self._require_run()
        with self._lock:
            if self._sessions:
                raise GatewayError(409, "campaigns are still active")
            self._finished = True
            all_outcomes = [
                outcome for seed in self._seeds for outcome in self._outcomes.get(seed, [])
            ]
            per_seed = sorted(self._per_seed, key=lambda r: self._seeds.index(r["seed"]))
        if not all_outcomes:
            raise GatewayError(409, "no campaigns were recorded")
        config = self._config()
        summary = _aggregate(all_outcomes, config)
        summary["per_seed"] = per_seed
        summary["confidence_intervals"] = _seed_confidence_intervals(per_seed)
        summary["risk_calibration"]["seed_confidence_intervals"] = {
            "brier_score": _bootstrap_mean_ci(
                [float(r["risk_brier_score"]) for r in per_seed if r.get("risk_brier_score") is not None],
                seed=20261205 + len(per_seed),
            ),
            "expected_calibration_error": _bootstrap_mean_ci(
                [float(r["risk_ece"]) for r in per_seed if r.get("risk_ece") is not None],
                seed=20261206 + len(per_seed),
            ),
        }
        cases_seen = sorted({o.case_id for o in all_outcomes})
        summary["evaluation_contract"] = {
            "scenario_family_holdout": True,
            "unseen_cases": [c for c in cases_seen if c in {"S6", "S7", "S8", "S9"}],
            "time_drift_regime": self.time_regime,
            "subgroup_dimensions": ["actor_role", "country"],
            "low_and_slow_case": "S9" in cases_seen,
            "synthetic_data_only": True,
        }
        config["action_trace"] = {
            "schema_version": ACTION_TRACE_SCHEMA_VERSION,
            "path": "actions.jsonl",
            "records": sum(len(o.action_records) for o in all_outcomes),
            "all_selected_actions": True,
            "includes_wait_and_validation_failures": True,
            "synthetic_data_only": True,
        }
        summary["action_trace"] = config["action_trace"]
        ai_traces = self.trace_recorder.snapshot()
        trace_counts = Counter(trace.get("role") for trace in ai_traces)
        config["ai_trace"] = {
            "schema_version": TRACE_SCHEMA_VERSION,
            "path": "ai_traces.jsonl",
            "records": len(ai_traces),
            "defender_records": trace_counts.get("defender", 0),
            "attacker_records_on_defender_machine": trace_counts.get("attacker", 0),
        }
        summary["ai_trace"] = config["ai_trace"]
        summary["split_deployment"] = config["split_deployment"]
        _write_artifacts(self.output, all_outcomes, summary, config, ai_traces=ai_traces)
        if self._progress is not None:
            self._progress.completed(campaign_errors=summary["campaign_errors"])
            self._progress.close()
        if self.on_run_finished is not None:
            self.on_run_finished()
        return {"ok": True, "campaigns": len(all_outcomes)}

    def _config(self) -> dict[str, Any]:
        cfg = self.defense_config
        defender_calls = sum(agent.llm.calls for agent in self._agents.values())
        defender_failures = sum(agent.llm.failures for agent in self._agents.values())
        return {
            "campaign_version": "pilot-v2",
            "deployment": "split_two_machine",
            "split_deployment": {
                "protocol": protocol.PROTOCOL_VERSION,
                "role": "defender_gateway",
                "network_policy": self.policy.describe() if self.policy else None,
                "run_id": (self._run or {}).get("run_id"),
                "attacker_manifest": (self._run or {}).get("attacker_manifest"),
                "comparable_to_single_machine": False,
                "note": (
                    "Network latency and two hosts change timing; treat as a "
                    "separate split-deployment validation condition."
                ),
            },
            "seeds": list(self._seeds),
            "training_cases": list(self.training_cases),
            "budget_per_campaign": self.budget,
            "delay_seconds": self.delay_seconds,
            "time_regime": self.time_regime,
            "llm_mode": cfg.llm_mode,
            "ml_weight": cfg.ml_weight,
            "llm_timeout": cfg.llm_timeout,
            "llm_num_predict": cfg.llm_num_predict,
            "llm_num_ctx": cfg.llm_num_ctx,
            "llm_keep_alive": cfg.llm_keep_alive,
            "llm_gate_mode": cfg.llm_gate_mode,
            "llm_boundary_margin": cfg.llm_boundary_margin,
            "llm_placement": cfg.llm_placement,
            "llm_block_threshold": cfg.llm_block_threshold,
            "defender_llm_model": cfg.ollama_model,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "container_only": True,
            "service_topology": "service_topology.json",
            "env_notes": {
                **_ollama_env_notes(cfg),
                "defender_llm": {
                    "configured_model": cfg.ollama_model,
                    "calls": defender_calls,
                    "failures": defender_failures,
                },
            },
            "reproducibility": {
                "defender_ai": {
                    **ollama_model_metadata(
                        tags_url=cfg.ollama_tags_url,
                        configured_model=cfg.ollama_model,
                        enabled=cfg.llm_mode == "ollama",
                        temperature=cfg.llm_temperature,
                        seed=cfg.llm_seed,
                        prompt_template_sha256=DEFENDER_PROMPT_TEMPLATE_SHA256,
                        request_timeout_seconds=cfg.llm_timeout,
                    ),
                    "llm_gate_mode": cfg.llm_gate_mode,
                    "llm_block_threshold": cfg.llm_block_threshold,
                },
                "software_versions": {"scikit_learn": sklearn_version()},
            },
        }

    def log_rejected_peer(self, peer: str, reason: str) -> None:
        try:
            self.output.mkdir(parents=True, exist_ok=True)
            with self.rejected_peers_path.open("a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(
                        {
                            "recorded_at": datetime.now(timezone.utc).isoformat(),
                            "peer_ip": peer,
                            "reason": reason,
                        }
                    )
                    + "\n"
                )
        except OSError:
            pass


class _GatewayHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True  # Linux container: rebinding after TIME_WAIT only

    def __init__(self, address: tuple[str, int], handler: type, gateway: SplitGateway, policy: GatewayPolicy) -> None:
        self.gateway = gateway
        self.policy = policy
        super().__init__(address, handler)

    def verify_request(self, request: Any, client_address: Any) -> bool:  # noqa: ANN401
        peer = str(client_address[0])
        if self.policy.peer_allowed(peer):
            return True
        self.gateway.log_rejected_peer(peer, "peer_not_allowed")
        return False


def _make_handler() -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "FinSecSplitGateway/1"
        sys_version = ""

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self) -> bool:
            server: _GatewayHTTPServer = self.server  # type: ignore[assignment]
            token = server.policy.token
            if token is None:
                return True
            supplied = self.headers.get(TOKEN_HEADER, "")
            ok = hmac.compare_digest(supplied.encode("utf-8"), token.encode("utf-8"))
            if not ok:
                server.gateway.log_rejected_peer(self.client_address[0], "bad_token")
            return ok

        def do_GET(self) -> None:  # noqa: N802
            if not self._authorized():
                self._send(401, {"error": "unauthorized"})
                return
            if self.path != protocol.PATH_HEALTH:
                self._send(404, {"error": "not_found"})
                return
            self._send(
                200,
                {
                    "status": "ok",
                    "protocol": protocol.PROTOCOL_VERSION,
                    "synthetic": True,
                    "peer_seen": self.client_address[0],
                },
            )

        def do_POST(self) -> None:  # noqa: N802
            if not self._authorized():
                self._send(401, {"error": "unauthorized"})
                return
            if self.path not in protocol.POST_PATHS:
                self._send(404, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if length < 0 or length > protocol.MAX_BODY_BYTES:
                self._send(413, {"error": "body_too_large"})
                return
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._send(400, {"error": "invalid_json"})
                return
            if not isinstance(body, dict):
                self._send(400, {"error": "body_must_be_object"})
                return
            gateway: SplitGateway = self.server.gateway  # type: ignore[attr-defined]
            routes = {
                protocol.PATH_RUN_START: gateway.start_run,
                protocol.PATH_CAMPAIGN_START: gateway.start_campaign,
                protocol.PATH_CAMPAIGN_STEP: gateway.step,
                protocol.PATH_CAMPAIGN_FINISH: gateway.finish_campaign,
                protocol.PATH_SEED_FINISH: gateway.finish_seed,
                protocol.PATH_RUN_FINISH: gateway.finish_run,
            }
            try:
                result = routes[self.path](body)
            except GatewayError as exc:
                self._send(exc.status, {"error": exc.message})
                return
            except Exception as exc:  # keep the gateway alive; report the type only
                self._send(500, {"error": type(exc).__name__})
                return
            self._send(200, result)

        def do_PUT(self) -> None:  # noqa: N802
            self._send(405, {"error": "method_not_allowed"})

        do_PATCH = do_PUT
        do_DELETE = do_PUT

    return Handler


def create_gateway_server(gateway: SplitGateway, policy: GatewayPolicy) -> _GatewayHTTPServer:
    return _GatewayHTTPServer((policy.bind_host, policy.port), _make_handler(), gateway, policy)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m finsec.mock_lab.split.gateway",
        description=(
            "Defender-side gateway for the split deployment. Loopback by "
            "default; a LAN address must be passed explicitly with one peer IP."
        ),
    )
    parser.add_argument("--output", default="results/split/gateway")
    parser.add_argument("--bind-host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--allowed-client-ip", default="127.0.0.1")
    parser.add_argument(
        "--nat-peer-ip",
        default="",
        help="Docker Desktop only: the one source address Docker shows for published-port traffic.",
    )
    parser.add_argument("--allow-container-bind", action="store_true")
    parser.add_argument("--training-cases", default="S1,S2,S3")
    parser.add_argument("--time-regime", choices=["baseline", "drifted"], default="baseline")
    parser.add_argument("--budget", type=int, default=20)
    parser.add_argument("--delay-ms", type=int, default=50)
    parser.add_argument("--progress-interval", type=int, default=1)
    parser.add_argument(
        "--exit-after-run",
        action="store_true",
        help="Stop the gateway once the attacker finishes the run (ends the container).",
    )
    parser.add_argument("--defender-llm-model", default="qwen2.5:14b")
    parser.add_argument("--llm-mode", choices=["off", "ollama"], default="off")
    parser.add_argument("--ml-weight", type=float, default=0.45)
    parser.add_argument("--llm-timeout", type=float, default=180.0)
    parser.add_argument("--llm-num-predict", type=int, default=128)
    parser.add_argument("--llm-num-ctx", type=int, default=1024)
    parser.add_argument("--llm-keep-alive", default="10m")
    parser.add_argument("--llm-gate-mode", choices=["all", "boundary"], default="all")
    parser.add_argument("--llm-boundary-margin", type=float, default=0.10)
    parser.add_argument("--llm-block-threshold", type=float, default=None)
    parser.add_argument(
        "--llm-placement",
        choices=["inline", "gated_advisor", "async_soc"],
        default="gated_advisor",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    require_container()
    if args.llm_block_threshold is not None and not 0.0 <= args.llm_block_threshold <= 1.0:
        raise SystemExit("--llm-block-threshold must be between 0 and 1")
    try:
        policy = build_gateway_policy(
            bind_host=args.bind_host,
            port=args.port,
            allowed_client_ip=args.allowed_client_ip,
            nat_peer_ip=args.nat_peer_ip or None,
            token=os.environ.get(TOKEN_ENV) or None,
            allow_container_bind=args.allow_container_bind,
        )
    except SplitPolicyError as exc:
        raise SystemExit(f"network policy refused: {exc}") from exc
    defense_config = DefenseConfig(
        ollama_model=args.defender_llm_model,
        ml_weight=args.ml_weight,
        llm_mode=args.llm_mode,
        llm_timeout=args.llm_timeout,
        llm_num_predict=args.llm_num_predict,
        llm_num_ctx=args.llm_num_ctx,
        llm_keep_alive=args.llm_keep_alive,
        llm_gate_mode=args.llm_gate_mode,
        llm_boundary_margin=args.llm_boundary_margin,
        llm_placement=args.llm_placement,
        llm_block_threshold=args.llm_block_threshold,
    )
    gateway = SplitGateway(
        output=Path(args.output),
        defense_config=defense_config,
        training_cases=tuple(c.strip() for c in args.training_cases.split(",") if c.strip()),
        budget=args.budget,
        delay_seconds=max(0, args.delay_ms) / 1000.0,
        time_regime=args.time_regime,
        progress_interval=args.progress_interval,
        policy=policy,
    )
    server = create_gateway_server(gateway, policy)
    if args.exit_after_run:
        def _stop_soon() -> None:
            # Let the run/finish answer reach the attacker first.
            time.sleep(2.0)
            server.shutdown()

        gateway.on_run_finished = lambda: threading.Thread(
            target=_stop_soon, daemon=True
        ).start()
    print(
        "FinSec split gateway listening: "
        + json.dumps(policy.describe(), ensure_ascii=False),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
