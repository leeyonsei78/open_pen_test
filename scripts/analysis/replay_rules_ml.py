from __future__ import annotations

"""Replay the recorded event streams through the rules+ML path only.

This is a read-only analysis tool. It does not execute campaigns or contact
Ollama. It reconstructs the per-seed S1-S3 training rows used by the runner,
fits/calibrates a deterministic rules+ML defender, and replays the saved
events in campaign/step order.
"""

import argparse
import csv
import hashlib
import json
import shlex
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from finsec.mock_lab.ai_trace import AITraceRecorder
from finsec.mock_lab.defense import DefenseAgent, DefenseConfig
from finsec.mock_lab.runner import _training_rows
from finsec.mock_lab.scenarios import build_scenario


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def truth(value: Any) -> bool:
    return str(value).strip().lower() in {"true", "1", "yes"}


def campaign_seed(campaign_id: str) -> int:
    return int(campaign_id.rsplit("_s", 1)[1])


def replay_scenario_case_id(case_id: str, campaign_id: str) -> str:
    """Recover the normal hard-negative variant lost by campaigns.csv."""
    if case_id != "NORMAL":
        return case_id
    lowered = campaign_id.lower()
    if "normal-approver" in lowered:
        return "NORMAL_APPROVER"
    if "normal-new-device" in lowered:
        return "NORMAL_NEW_DEVICE"
    if "normal-travel" in lowered:
        return "NORMAL_TRAVEL"
    if "normal-default" in lowered:
        return "NORMAL_DEFAULT"
    raise ValueError(f"cannot recover normal scenario variant from {campaign_id}")


def git_commit() -> str | None:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def command_string() -> str:
    return "python -X utf8 " + " ".join(shlex.quote(item) for item in sys.argv)


def replay_condition(
    condition_dir: Path,
    *,
    training_cases: tuple[str, ...],
    ml_weight: float | None,
    fpr_target: float,
) -> dict[str, Any]:
    campaigns_path = condition_dir / "campaigns.csv"
    events_path = condition_dir / "events.jsonl"
    decisions_path = condition_dir / "decisions.jsonl"
    summary_path = condition_dir / "summary.json"
    campaigns = {row["campaign_id"]: row for row in read_csv(campaigns_path)}
    events = read_jsonl(events_path)
    decisions = read_jsonl(decisions_path)
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    config = summary.get("config", {})
    actual_ml_weight = (
        float(ml_weight) if ml_weight is not None else float(config.get("ml_weight", 0.45))
    )
    configured_training_cases = tuple(
        training_cases or tuple(config.get("training_cases", ("S1", "S2", "S3")))
    )
    time_regime = str(config.get("time_regime", "baseline"))

    decision_by_event: dict[str, dict[str, Any]] = {}
    join_errors: list[dict[str, Any]] = []
    for row in decisions:
        event_id = str(row.get("event_id", ""))
        if event_id in decision_by_event:
            join_errors.append({"type": "duplicate_decision_event_id", "event_id": event_id})
        decision_by_event[event_id] = row

    events_by_campaign: dict[str, list[tuple[int, dict[str, Any], dict[str, Any]]]] = (
        defaultdict(list)
    )
    for event in events:
        event_id = str(event.get("event_id", ""))
        saved = decision_by_event.get(event_id)
        if saved is None:
            join_errors.append({"type": "event_without_decision", "event_id": event_id})
            continue
        campaign_id = str(event.get("campaign_id", ""))
        if campaign_id != str(saved.get("campaign_id", "")):
            join_errors.append(
                {
                    "type": "campaign_id_mismatch",
                    "event_id": event_id,
                    "event_campaign_id": campaign_id,
                    "decision_campaign_id": saved.get("campaign_id"),
                }
            )
        try:
            step = int(saved["step"])
        except (KeyError, TypeError, ValueError):
            join_errors.append({"type": "invalid_step", "event_id": event_id})
            continue
        if campaign_id not in campaigns:
            join_errors.append({"type": "event_without_campaign", "event_id": event_id})
            continue
        events_by_campaign[campaign_id].append((step, event, saved))

    if len(events) != len(decisions):
        join_errors.append(
            {
                "type": "event_decision_count_mismatch",
                "events": len(events),
                "decisions": len(decisions),
            }
        )
    if join_errors:
        raise ValueError(json.dumps(join_errors[:20], ensure_ascii=False))

    records: list[dict[str, Any]] = []
    seed_summaries: list[dict[str, Any]] = []
    for seed in sorted({campaign_seed(cid) for cid in events_by_campaign}):
        rows = _training_rows(seed, configured_training_cases)
        agent = DefenseAgent(
            DefenseConfig(
                ml_weight=actual_ml_weight,
                fpr_target=fpr_target,
                llm_mode="off",
                ollama_url="http://127.0.0.1:1/api/generate",
                ollama_tags_url="http://127.0.0.1:1/api/tags",
            ),
            trace_recorder=AITraceRecorder(),
        )
        agent.fit(rows)
        agent.calibrate(rows, fpr_target)
        seed_records = 0
        seed_decision_matches = 0
        seed_risk_matches = 0
        seed_campaigns = sorted(
            cid for cid in events_by_campaign if campaign_seed(cid) == seed
        )
        for campaign_id in seed_campaigns:
            campaign = campaigns[campaign_id]
            scenario_case_id = replay_scenario_case_id(
                str(campaign["case_id"]), campaign_id
            )
            scenario = build_scenario(scenario_case_id, campaign_id)
            baseline = dict(scenario.baseline)
            if time_regime == "drifted" and baseline.get("time_bucket") == "business_hours":
                baseline["time_bucket"] = "after_hours"
            agent.reset(baseline)
            for step, event, saved in sorted(
                events_by_campaign[campaign_id], key=lambda item: (item[0], item[1]["event_id"])
            ):
                assessment = agent.assess(event)
                replay_decision = agent.decide(assessment, event)
                saved_assessment = saved.get("assessment") or {}
                decision_match = replay_decision == saved.get("decision")
                risk_match = assessment.get("risk_score") == saved_assessment.get("risk_score")
                seed_records += 1
                seed_decision_matches += int(decision_match)
                seed_risk_matches += int(risk_match)
                records.append(
                    {
                        "event_id": event["event_id"],
                        "campaign_id": campaign_id,
                        "case_id": campaign["case_id"],
                        "replay_scenario_case_id": scenario_case_id,
                        "seed": seed,
                        "step": step,
                        "is_attack": truth(campaign["is_attack"]),
                        "replay_risk_score": assessment.get("risk_score"),
                        "replay_recommended_action": assessment.get("recommended_action"),
                        "replay_decision": replay_decision,
                        "saved_risk_score": saved_assessment.get("risk_score"),
                        "saved_decision": saved.get("decision"),
                        "decision_match": decision_match,
                        "risk_score_match": risk_match,
                    }
                )
        seed_summaries.append(
            {
                "seed": seed,
                "campaigns": len(seed_campaigns),
                "events": seed_records,
                "decision_matches": seed_decision_matches,
                "decision_match_rate": (
                    round(seed_decision_matches / seed_records, 6) if seed_records else None
                ),
                "risk_score_matches": seed_risk_matches,
                "risk_score_match_rate": (
                    round(seed_risk_matches / seed_records, 6) if seed_records else None
                ),
            }
        )

    decision_mismatches = [row for row in records if not row["decision_match"]]
    risk_mismatches = [row for row in records if not row["risk_score_match"]]
    input_paths = [campaigns_path, events_path, decisions_path, summary_path]
    source_paths = [
        ROOT / "src/finsec/mock_lab/defense.py",
        ROOT / "src/finsec/mock_lab/runner.py",
        ROOT / "src/finsec/mock_lab/scenarios.py",
        Path(__file__).resolve(),
    ]
    return {
        "schema_version": "v2-10seed-rules-ml-replay-v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "branch": "exp/multi-agent-protocol-v2",
        "condition_dir": condition_dir.relative_to(ROOT).as_posix(),
        "no_experiment_rerun": True,
        "llm_contacted": False,
        "training_cases": list(configured_training_cases),
        "ml_weight": actual_ml_weight,
        "fpr_target": fpr_target,
        "time_regime": time_regime,
        "replay_definition": (
            "Reconstruct the runner's per-seed S1-S3 training rows, fit and calibrate "
            "DefenseAgent with llm_mode=off, reset campaign state from build_scenario "
            "baseline, then assess saved events in recorded step order."
        ),
        "join": {
            "events": len(events),
            "decisions": len(decisions),
            "campaigns": len(campaigns),
            "event_decision_joined": len(records),
            "join_errors": join_errors,
        },
        "comparison_to_saved_decisions": {
            "records": len(records),
            "decision_matches": sum(row["decision_match"] for row in records),
            "decision_match_rate": (
                round(sum(row["decision_match"] for row in records) / len(records), 6)
                if records
                else None
            ),
            "risk_score_matches": sum(row["risk_score_match"] for row in records),
            "risk_score_match_rate": (
                round(sum(row["risk_score_match"] for row in records) / len(records), 6)
                if records
                else None
            ),
            "decision_mismatch_examples": decision_mismatches[:20],
            "risk_score_mismatch_examples": risk_mismatches[:20],
        },
        "per_seed": seed_summaries,
        "records": records,
        "metadata": {
            "analysis_script": Path(__file__).resolve().relative_to(ROOT).as_posix(),
            "analysis_script_sha256": sha256_file(Path(__file__).resolve()),
            "input_sha256": {
                path.relative_to(ROOT).as_posix(): sha256_file(path) for path in input_paths
            },
            "source_sha256": {
                path.relative_to(ROOT).as_posix(): sha256_file(path) for path in source_paths
            },
            "execution_command": command_string(),
            "git_commit": git_commit(),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--condition-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--training-cases", default="")
    parser.add_argument("--ml-weight", type=float, default=None)
    parser.add_argument("--fpr-target", type=float, default=0.01)
    args = parser.parse_args()
    training_cases = tuple(
        item.strip() for item in args.training_cases.split(",") if item.strip()
    )
    result = replay_condition(
        args.condition_dir.resolve(),
        training_cases=training_cases,
        ml_weight=args.ml_weight,
        fpr_target=args.fpr_target,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    comparison = result["comparison_to_saved_decisions"]
    print(
        json.dumps(
            {
                "condition": result["condition_dir"],
                "events": comparison["records"],
                "decision_match_rate": comparison["decision_match_rate"],
                "risk_score_match_rate": comparison["risk_score_match_rate"],
                "mismatch_examples": comparison["decision_mismatch_examples"][:3],
                "output": str(args.output),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
