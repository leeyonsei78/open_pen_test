from __future__ import annotations

"""Post hoc threshold sweep over the recorded A/B event streams.

No campaigns are rerun. The LLM-only mode is always calculated. When a
rules+ML replay JSON is supplied, the script additionally calculates the
rules/ML-block OR LLM-risk-threshold mode.
"""

import argparse
import csv
import hashlib
import json
import random
import shlex
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]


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


def seed_of(campaign_id: str) -> int:
    return int(campaign_id.rsplit("_s", 1)[1])


def git_commit() -> str | None:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def command_string() -> str:
    return "python -X utf8 " + " ".join(shlex.quote(item) for item in sys.argv)


def path_label(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def bootstrap_ci(
    values: list[float], *, seed: int, replicates: int = 10_000
) -> dict[str, Any]:
    if not values:
        return {
            "n": 0,
            "mean": None,
            "ci95": [None, None],
            "method": "not_estimable",
            "seed": seed,
            "replicates": 0,
        }
    mean = sum(values) / len(values)
    rng = random.Random(seed)
    samples = sorted(
        sum(rng.choice(values) for _ in values) / len(values)
        for _ in range(replicates)
    )
    low = samples[int(0.025 * (len(samples) - 1))]
    high = samples[int(0.975 * (len(samples) - 1))]
    return {
        "n": len(values),
        "mean": round(mean, 6),
        "ci95": [round(low, 6), round(high, 6)],
        "method": "nonparametric_percentile_bootstrap_over_seed_differences",
        "seed": seed,
        "replicates": replicates,
    }


def load_condition(condition_dir: Path) -> dict[str, Any]:
    campaigns_path = condition_dir / "campaigns.csv"
    decisions_path = condition_dir / "decisions.jsonl"
    summary_path = condition_dir / "summary.json"
    return {
        "name": condition_dir.name,
        "dir": condition_dir,
        "campaigns": {
            row["campaign_id"]: row for row in read_csv(campaigns_path)
        },
        "decisions": read_jsonl(decisions_path),
        "summary": json.loads(summary_path.read_text(encoding="utf-8")),
        "paths": [campaigns_path, decisions_path, summary_path],
    }


def actual_policy_metrics(condition: dict[str, Any]) -> dict[int, dict[str, float]]:
    campaigns = condition["campaigns"]
    decisions = condition["decisions"]
    per_seed: dict[int, dict[str, float]] = {}
    for seed in range(1, 11):
        seed_campaigns = [
            row for cid, row in campaigns.items() if seed_of(cid) == seed
        ]
        seed_ids = {row["campaign_id"] for row in seed_campaigns}
        rows = [row for row in decisions if row["campaign_id"] in seed_ids]
        attack_campaigns = [row for row in seed_campaigns if truth(row["is_attack"])]
        normal_campaigns = [
            row for row in seed_campaigns if not truth(row["is_attack"])
        ]
        attack_rows = [
            row for row in rows if truth(campaigns[row["campaign_id"]]["is_attack"])
        ]
        normal_rows = [
            row for row in rows if not truth(campaigns[row["campaign_id"]]["is_attack"])
        ]
        blocked = lambda row: row.get("decision") != "allow"
        attack_by_campaign = defaultdict(list)
        normal_by_campaign = defaultdict(list)
        for row in normal_rows:
            normal_by_campaign[row["campaign_id"]].append(row)
        for row in attack_rows:
            attack_by_campaign[row["campaign_id"]].append(row)
        per_seed[seed] = {
            "attack_campaign_block_rate": round(
                sum(any(blocked(row) for row in attack_by_campaign[cid]) for cid in attack_by_campaign)
                / len(attack_campaigns),
                6,
            ),
            "saved_primary_objective_block_rate": round(
                sum(not truth(row["objective_executed"]) for row in attack_campaigns)
                / len(attack_campaigns),
                6,
            ),
            "attack_event_detection_rate": round(
                sum(blocked(row) for row in attack_rows) / len(attack_rows), 6
            ),
            "normal_event_friction_rate": round(
                sum(blocked(row) for row in normal_rows) / len(normal_rows), 6
            ),
            "normal_campaign_friction_rate": round(
                sum(any(blocked(row) for row in normal_by_campaign[cid]) for cid in normal_by_campaign)
                / len(normal_campaigns),
                6,
            ),
        }
    return per_seed


def policy_metrics(
    condition: dict[str, Any],
    blocked_by_event: dict[str, bool],
) -> dict[int, dict[str, float]]:
    campaigns = condition["campaigns"]
    decisions = condition["decisions"]
    by_seed: dict[int, dict[str, float]] = {}
    for seed in range(1, 11):
        seed_campaigns = [
            row for cid, row in campaigns.items() if seed_of(cid) == seed
        ]
        seed_ids = {row["campaign_id"] for row in seed_campaigns}
        rows = [row for row in decisions if row["campaign_id"] in seed_ids]
        attack_campaigns = [row for row in seed_campaigns if truth(row["is_attack"])]
        normal_campaigns = [
            row for row in seed_campaigns if not truth(row["is_attack"])
        ]
        attack_rows = [
            row for row in rows if truth(campaigns[row["campaign_id"]]["is_attack"])
        ]
        normal_rows = [
            row for row in rows if not truth(campaigns[row["campaign_id"]]["is_attack"])
        ]
        attack_by_campaign = defaultdict(list)
        normal_by_campaign = defaultdict(list)
        objective_blocks: dict[str, bool] = {}
        for row in rows:
            is_blocked = bool(blocked_by_event[row["event_id"]])
            if truth(campaigns[row["campaign_id"]]["is_attack"]):
                attack_by_campaign[row["campaign_id"]].append(is_blocked)
            if not truth(campaigns[row["campaign_id"]]["is_attack"]):
                normal_by_campaign[row["campaign_id"]].append(is_blocked)
        by_seed[seed] = {
            "attack_campaign_block_rate": round(
                sum(any(values) for values in attack_by_campaign.values())
                / len(attack_campaigns),
                6,
            ),
            "attack_event_detection_rate": round(
                sum(blocked_by_event[row["event_id"]] for row in attack_rows)
                / len(attack_rows),
                6,
            ),
            "normal_event_friction_rate": round(
                sum(blocked_by_event[row["event_id"]] for row in normal_rows)
                / len(normal_rows),
                6,
            ),
            "normal_campaign_friction_rate": round(
                sum(any(values) for values in normal_by_campaign.values())
                / len(normal_campaigns),
                6,
            ),
        }
    return by_seed


def paired_results(
    b_by_seed: dict[int, dict[str, float]],
    a_by_seed: dict[int, dict[str, float]],
    *,
    bootstrap_seed: int,
) -> dict[str, Any]:
    metrics = (
        "attack_campaign_block_rate",
        "attack_event_detection_rate",
        "normal_event_friction_rate",
        "normal_campaign_friction_rate",
    )
    result: dict[str, Any] = {}
    for metric in metrics:
        a_values = [a_by_seed[seed][metric] for seed in range(1, 11)]
        b_values = [b_by_seed[seed][metric] for seed in range(1, 11)]
        differences = [b - a for a, b in zip(a_values, b_values)]
        result[metric] = {
            "A_by_seed": a_values,
            "B_by_seed": b_values,
            "B_minus_A_by_seed": differences,
            "A_mean": round(sum(a_values) / 10, 6),
            "B_mean": round(sum(b_values) / 10, 6),
            "B_minus_A_mean": round(sum(differences) / 10, 6),
            "difference_bootstrap_95": bootstrap_ci(
                differences, seed=bootstrap_seed
            ),
        }
    return result


def run_variant(
    *,
    a: dict[str, Any],
    b: dict[str, Any],
    traces_path: Path,
    thresholds: tuple[float, ...],
    bootstrap_seed: int,
    replay_path: Path | None,
    progress_log: Path | None,
    variant_name: str,
) -> dict[str, Any]:
    a_baseline = actual_policy_metrics(a)
    traces = read_jsonl(traces_path)
    trace_by_key = {(row["campaign_id"], int(row["step"])): row for row in traces}
    b_decisions = b["decisions"]
    b_event_ids = {row["event_id"] for row in b_decisions}
    if len(trace_by_key) != len(traces) or b_event_ids != {
        row["event_id"] for row in traces
    }:
        raise ValueError("B trace/decision event set mismatch")

    replay_by_event: dict[str, dict[str, Any]] = {}
    if replay_path is not None:
        replay = json.loads(replay_path.read_text(encoding="utf-8"))
        replay_by_event = {row["event_id"]: row for row in replay["records"]}
        if set(replay_by_event) != b_event_ids:
            raise ValueError("B rules/ML replay event set mismatch")

    b_results: dict[str, Any] = {}
    candidate_rows: list[dict[str, Any]] = []
    for threshold in thresholds:
        llm_blocked: dict[str, bool] = {}
        combined_blocked: dict[str, bool] = {}
        for row in b_decisions:
            trace = trace_by_key[(row["campaign_id"], int(row["step"]))]
            if truth(trace.get("fallback")):
                llm_block = row.get("decision") != "allow"
            else:
                response = trace.get("response_json") or {}
                llm_block = float(response["risk_score"]) >= threshold
            llm_blocked[row["event_id"]] = llm_block
            if replay_by_event:
                rules_ml_block = (
                    replay_by_event[row["event_id"]]["replay_decision"] != "allow"
                )
                combined_blocked[row["event_id"]] = (
                    rules_ml_block or llm_block
                )
        llm_metrics = policy_metrics(b, llm_blocked)
        item: dict[str, Any] = {
            "threshold": threshold,
            "llm_only": {
                "B_by_seed": llm_metrics,
                "paired_vs_A": paired_results(
                    llm_metrics, a_baseline, bootstrap_seed=bootstrap_seed
                ),
            },
        }
        basis_metrics = llm_metrics
        if replay_by_event:
            combined_metrics = policy_metrics(b, combined_blocked)
            item["rules_ml_plus_llm"] = {
                "B_by_seed": combined_metrics,
                "paired_vs_A": paired_results(
                    combined_metrics, a_baseline, bootstrap_seed=bootstrap_seed
                ),
            }
            basis_metrics = combined_metrics
        attack_mean = sum(
            basis_metrics[seed]["attack_campaign_block_rate"] for seed in range(1, 11)
        ) / 10
        normal_mean = sum(
            basis_metrics[seed]["normal_event_friction_rate"] for seed in range(1, 11)
        ) / 10
        candidate = attack_mean > 0.875 and normal_mean <= 0.10
        candidate_rows.append(
            {
                "threshold": threshold,
                "attack_campaign_block_rate_mean": round(attack_mean, 6),
                "normal_event_friction_rate_mean": round(normal_mean, 6),
                "candidate": candidate,
            }
        )
        if progress_log is not None:
            now = datetime.now().strftime("%H:%M:%S")
            metric_mean = {
                key: round(
                    sum(basis_metrics[seed][key] for seed in range(1, 11)) / 10, 6
                )
                for key in (
                    "attack_campaign_block_rate",
                    "attack_event_detection_rate",
                    "normal_event_friction_rate",
                    "normal_campaign_friction_rate",
                )
            }
            line = (
                f"[{now}] {variant_name} t={threshold:.1f} 완료: "
                f"공격 캠페인 차단={metric_mean['attack_campaign_block_rate']:.6f}, "
                f"공격 이벤트 탐지={metric_mean['attack_event_detection_rate']:.6f}, "
                f"정상 이벤트 마찰={metric_mean['normal_event_friction_rate']:.6f}, "
                f"정상 캠페인 마찰={metric_mean['normal_campaign_friction_rate']:.6f}"
            )
            with progress_log.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line + "\n")
            print(line, flush=True)
        b_results[str(threshold)] = item

    selected = sorted(
        (row for row in candidate_rows if row["candidate"]),
        key=lambda row: (row["normal_event_friction_rate_mean"], -row["threshold"]),
    )
    return {
        "variant": variant_name,
        "thresholds": list(thresholds),
        "A_saved_primary_objective_block_rate_by_seed": {
            str(seed): a_baseline[seed]["saved_primary_objective_block_rate"]
            for seed in range(1, 11)
        },
        "per_threshold": b_results,
        "candidate_evaluation": {
            "criterion": (
                "mean attack campaign block rate > 0.875 AND mean normal event "
                "friction rate <= 0.10 over the ten seed summaries"
            ),
            "candidates": candidate_rows,
            "selected_candidate": selected[0] if selected else None,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--a-dir", type=Path, required=True)
    parser.add_argument("--b-dir", type=Path, required=True)
    parser.add_argument("--b-traces", type=Path, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-md", type=Path, required=True)
    parser.add_argument("--bootstrap-seed", type=int, default=20261222)
    parser.add_argument("--replay-b", type=Path, default=None)
    parser.add_argument("--progress-log", type=Path, default=None)
    parser.add_argument("--variant-name", default="1-2-prime-llm-only")
    args = parser.parse_args()
    a = load_condition(args.a_dir.resolve())
    b = load_condition(args.b_dir.resolve())
    thresholds = (0.5, 0.6, 0.7, 0.8, 0.9)
    variant = run_variant(
        a=a,
        b=b,
        traces_path=args.b_traces.resolve(),
        thresholds=thresholds,
        bootstrap_seed=args.bootstrap_seed,
        replay_path=args.replay_b.resolve() if args.replay_b else None,
        progress_log=args.progress_log.resolve() if args.progress_log else None,
        variant_name=args.variant_name,
    )
    input_paths = [
        *a["paths"],
        *b["paths"],
        args.b_traces.resolve(),
    ]
    if args.replay_b:
        input_paths.append(args.replay_b.resolve())
    metadata = {
        "analysis_script": Path(__file__).resolve().relative_to(ROOT).as_posix(),
        "analysis_script_sha256": sha256_file(Path(__file__).resolve()),
        "input_sha256": {
            path_label(path): sha256_file(path)
            for path in sorted(set(input_paths))
        },
        "execution_command": command_string(),
        "git_commit": git_commit(),
        "created_utc": datetime.now(timezone.utc).isoformat(),
    }
    result = {
        "schema_version": "v2-10seed-threshold-sweep-exploratory-v2",
        "branch": "exp/multi-agent-protocol-v2",
        "synthetic_data_only": True,
        "no_experiment_rerun": True,
        "post_hoc_statement": (
            "사후 탐색 분석: B 경로 위 계산, 공격자 경로 변화 미반영, "
            "임계값은 결과를 보고 선택"
        ),
        "bootstrap": {
            "seed": args.bootstrap_seed,
            "replicates": 10_000,
            "method": "nonparametric percentile bootstrap over ten seed differences",
        },
        "policy_definitions": {
            "llm_only": (
                "fallback=false: LLM risk_score >= t; fallback=true: recorded final "
                "decision != allow"
            ),
            "rules_ml_plus_llm": (
                "replayed rules/ML decision != allow OR fallback=false and "
                "LLM risk_score >= t; fallback=true uses replayed rules/ML decision"
            ),
            "attack_campaign_block": (
                "recorded-event campaign proxy: at least one recorded attack event "
                "in the campaign is blocked by the virtual policy"
            ),
            "attack_event_detection": "blocked attack events / all recorded attack events",
            "normal_event_friction": "blocked normal events / all recorded normal events",
            "normal_campaign_friction": (
                "normal campaigns with at least one blocked event / normal campaigns"
            ),
        },
        "limitations": [
            "공격 차단률은 하한(규칙/ML 미포함)이며, LLM-only 값은 rules/ML 차단을 포함하지 않는다.",
            "정상 마찰은 A의 규칙/ML 정상 마찰이 0이라는 전제와 기록 이벤트 경로에 기반한다.",
            "기록된 이벤트에 가상 판정을 적용하며, 공격자 경로 변화는 반영하지 않는다.",
            "fuzzer 기록에는 objective_event가 없을 수 있어, 탐색 캠페인 차단률은 "
            "기록 공격 이벤트 중 하나 이상이 차단된 비율이며 저장된 primary objective 차단률과 다를 수 있다.",
        ],
        "analysis": variant,
        "metadata": metadata,
    }
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    lines = [
        "# Exploratory threshold sweep",
        "",
        "> 사후 탐색 분석: B 경로 위 계산, 공격자 경로 변화 미반영, 임계값은 결과를 보고 선택.",
        "",
        f"- Variant: `{variant['variant']}`",
        "- No experiment was rerun.",
        "- Bootstrap: 10,000 replicates; seed `20261222`.",
        "- Attack campaign blocking uses the recorded-event campaign proxy: at least one recorded attack event is blocked.",
        "- 공격 차단률은 하한(규칙/ML 미포함). 정상 마찰은 A의 규칙/ML 정상 마찰이 0이라는 전제.",
        "- A의 저장된 primary objective 기반 공격 차단률 평균은 0.875000이며, paired sweep은 A/B 동일 recorded-event proxy를 사용한다.",
        "",
        "| t | attack campaign block | attack event detection | normal event friction | normal campaign friction | candidate |",
        "|---:|---:|---:|---:|---:|:---:|",
    ]
    for row in variant["candidate_evaluation"]["candidates"]:
        lines.append(
            f"| {row['threshold']:.1f} | {row['attack_campaign_block_rate_mean']:.6f} "
            f"| {sum(variant['per_threshold'][str(row['threshold'])][('rules_ml_plus_llm' if args.replay_b else 'llm_only')]['B_by_seed'][str(seed) if False else seed]['attack_event_detection_rate'] for seed in range(1, 11))/10:.6f} "
            f"| {row['normal_event_friction_rate_mean']:.6f} | "
            f"{sum(variant['per_threshold'][str(row['threshold'])][('rules_ml_plus_llm' if args.replay_b else 'llm_only')]['B_by_seed'][seed]['normal_campaign_friction_rate'] for seed in range(1, 11))/10:.6f} "
            f"| {'yes' if row['candidate'] else 'no'} |"
        )
    lines.extend(
        [
            "",
            "## Paired seed differences",
            "",
            "| t | metric | A mean | B mean | B−A mean | 95% bootstrap CI |",
            "|---:|---|---:|---:|---:|---:|",
        ]
    )
    metric_key = "rules_ml_plus_llm" if args.replay_b else "llm_only"
    for row in variant["candidate_evaluation"]["candidates"]:
        paired = variant["per_threshold"][str(row["threshold"])][metric_key][
            "paired_vs_A"
        ]
        for metric in (
            "attack_campaign_block_rate",
            "attack_event_detection_rate",
            "normal_event_friction_rate",
            "normal_campaign_friction_rate",
        ):
            item = paired[metric]
            lines.append(
                f"| {row['threshold']:.1f} | {metric} | {item['A_mean']:.6f} "
                f"| {item['B_mean']:.6f} | {item['B_minus_A_mean']:.6f} "
                f"| {item['difference_bootstrap_95']['ci95']} |"
            )
    lines.extend(
        [
            "",
            "Full seed-level values, paired differences, and bootstrap intervals are in the JSON output.",
            "",
            f"Metadata: `{metadata['analysis_script']}` SHA-256 `{metadata['analysis_script_sha256']}`; git `{metadata['git_commit']}`.",
        ]
    )
    args.output_md.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(
        json.dumps(
            {
                "output_json": str(args.output_json),
                "output_md": str(args.output_md),
                "variant": variant["variant"],
                "selected_candidate": variant["candidate_evaluation"]["selected_candidate"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
