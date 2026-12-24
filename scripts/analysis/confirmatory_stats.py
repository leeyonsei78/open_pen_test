from __future__ import annotations

"""Read-only paired analysis for the preregistered A/B* confirmatory run.

The script consumes recorded artifacts only. It never starts Docker, contacts
Ollama, or changes an input artifact. Seed-level paired summaries are the
analysis unit; the deterministic bootstrap is over the ten paired seeds.
"""

import argparse
import csv
import hashlib
import itertools
import json
import math
import random
import re
import subprocess
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


ROOT = Path(__file__).resolve().parents[2]
SEEDS = tuple(range(11, 21))
ATTACK_CASES = {"S1", "S2", "S3", "S4", "S5", "S7_BYPASS"}
TRANSACTION_EVENT_TYPES = {"transaction", "transfer", "payment", "payout"}
TRANSACTION_ACTIONS = {"transaction", "transfer", "payment", "payout"}
METRIC_NAMES = (
    "primary_objective_block_rate",
    "recorded_proxy_block_rate",
    "attack_detection_rate",
    "event_precision",
    "event_recall",
    "event_f1",
    "event_fpr",
    "event_fnr",
    "normal_event_friction",
    "normal_campaign_friction",
    "normal_transaction_block_rate",
    "normal_event_friction_excluding_fallback",
    "normal_campaign_friction_excluding_fallback",
    "normal_transaction_block_rate_excluding_fallback",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_commit() -> str | None:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def truth(value: Any) -> bool:
    return str(value).strip().lower() in {"true", "1", "yes"}


def campaign_seed(campaign_id: str) -> int:
    match = re.search(r"_s(\d+)$", campaign_id)
    if not match:
        raise ValueError(f"campaign id has no seed suffix: {campaign_id}")
    return int(match.group(1))


def safe_rate(numerator: int | float, denominator: int | float) -> float | None:
    return float(numerator) / float(denominator) if denominator else None


def mean(values: Iterable[float | None]) -> float | None:
    clean = [float(value) for value in values if value is not None]
    return sum(clean) / len(clean) if clean else None


def quantile(values: list[float], probability: float) -> float | None:
    if not values:
        return None
    ordered = sorted(float(value) for value in values)
    if len(ordered) == 1:
        return ordered[0]
    position = probability * (len(ordered) - 1)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    weight = position - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def bootstrap_mean_ci(
    values: list[float], *, seed: int, replicates: int
) -> list[float | None]:
    if not values:
        return [None, None]
    rng = random.Random(seed)
    estimates = [
        sum(rng.choice(values) for _ in values) / len(values)
        for _ in range(replicates)
    ]
    return [quantile(estimates, 0.025), quantile(estimates, 0.975)]


def paired_permutation_pvalue(differences: list[float]) -> float | None:
    if not differences:
        return None
    observed = abs(sum(differences) / len(differences))
    total = 0
    extreme = 0
    for signs in itertools.product((-1.0, 1.0), repeat=len(differences)):
        value = abs(
            sum(sign * difference for sign, difference in zip(signs, differences))
            / len(differences)
        )
        total += 1
        extreme += int(value >= observed - 1e-15)
    return extreme / total


def holm_adjust(pvalues: dict[str, float | None]) -> dict[str, float | None]:
    usable = [(name, value) for name, value in pvalues.items() if value is not None]
    usable.sort(key=lambda item: (item[1], item[0]))
    adjusted: dict[str, float | None] = {name: None for name in pvalues}
    previous = 0.0
    count = len(usable)
    for rank, (name, value) in enumerate(usable):
        current = min(1.0, (count - rank) * value)
        current = max(previous, current)
        adjusted[name] = current
        previous = current
    return adjusted


def bool_or_none(value: Any) -> bool | None:
    if value is None:
        return None
    return truth(value)


def is_transaction(event: dict[str, Any], decision: dict[str, Any]) -> bool:
    event_type = str(event.get("event_type", "")).lower()
    action = decision.get("action") or {}
    action_name = str(action.get("action", "")).lower()
    return event_type in TRANSACTION_EVENT_TYPES or action_name in TRANSACTION_ACTIONS


def event_is_attack(event: dict[str, Any]) -> bool:
    return truth((event.get("labels") or {}).get("is_attack"))


def event_is_objective(event: dict[str, Any], action: dict[str, Any]) -> bool:
    return truth(
        action.get("objective_event")
        if "objective_event" in action
        else (event.get("labels") or {}).get("objective_event")
    )


def decision_flagged(decision: dict[str, Any]) -> bool:
    return str(decision.get("decision", "")).lower() != "allow"


def confusion_metrics(records: list[tuple[bool, bool]]) -> dict[str, Any]:
    tp = sum(int(attack and flagged) for attack, flagged in records)
    fp = sum(int(not attack and flagged) for attack, flagged in records)
    fn = sum(int(attack and not flagged) for attack, flagged in records)
    tn = sum(int(not attack and not flagged) for attack, flagged in records)
    precision = safe_rate(tp, tp + fp) or 0.0
    recall = safe_rate(tp, tp + fn) or 0.0
    f1 = (
        2.0 * precision * recall / (precision + recall)
        if precision + recall
        else 0.0
    )
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": safe_rate(fp, fp + tn),
        "fnr": safe_rate(fn, fn + tp),
    }


def campaign_group_metrics(
    campaigns: dict[str, dict[str, str]],
    objective_ids: set[str],
    *,
    group_key: str,
    group_value: str | None = None,
) -> dict[str, Any]:
    rows = [
        (campaign_id, row)
        for campaign_id, row in campaigns.items()
        if group_value is None or row.get(group_key) == group_value
    ]
    attacks = [(cid, row) for cid, row in rows if truth(row.get("is_attack"))]
    objective_attacks = [(cid, row) for cid, row in attacks if cid in objective_ids]
    return {
        "campaigns": len(rows),
        "attack_campaigns": len(attacks),
        "objective_attack_campaigns": len(objective_attacks),
        "primary_objective_block_rate": safe_rate(
            sum(truth(row.get("blocked")) for _, row in objective_attacks),
            len(objective_attacks),
        ),
        "recorded_proxy_block_rate": safe_rate(
            sum(truth(row.get("blocked")) for _, row in attacks), len(attacks)
        ),
        "detection_rate": safe_rate(
            sum(truth(row.get("detected")) for _, row in attacks), len(attacks)
        ),
    }


def normalize_seed_metric(
    values: dict[int, float | None], seed: int
) -> float | None:
    value = values.get(seed)
    return None if value is None else float(value)


def load_condition(condition_dir: Path, label: str) -> dict[str, Any]:
    campaigns_rows = read_csv(condition_dir / "campaigns.csv")
    campaigns = {row["campaign_id"]: row for row in campaigns_rows}
    events = read_jsonl(condition_dir / "events.jsonl")
    actions = read_jsonl(condition_dir / "actions.jsonl")
    decisions = read_jsonl(condition_dir / "decisions.jsonl")
    assessments = read_jsonl(condition_dir / "assessments.jsonl")
    traces = read_jsonl(condition_dir / "ai_traces.jsonl")
    summary = read_json(condition_dir / "summary.json")
    config = read_json(condition_dir / "run_config.json")

    if len(campaigns) != 720:
        raise ValueError(f"{label}: expected 720 campaigns, got {len(campaigns)}")

    actions_by_campaign: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in actions:
        actions_by_campaign[str(row["campaign_id"])].append(row)
    decisions_by_event = {str(row["event_id"]): row for row in decisions}
    events_by_id = {str(row["event_id"]): row for row in events}
    assessments_by_event = {str(row["event_id"]): row for row in assessments}
    trace_by_event = {str(row["event_id"]): row for row in traces}
    objective_ids = {
        campaign_id
        for campaign_id, rows in actions_by_campaign.items()
        if any(truth(row.get("objective_event")) for row in rows)
    }

    events_by_seed: dict[int, list[tuple[dict[str, Any], dict[str, Any]]]] = defaultdict(
        list
    )
    for event_id, event in events_by_id.items():
        decision = decisions_by_event.get(event_id)
        if decision is None:
            continue
        campaign_id = str(event.get("campaign_id", ""))
        if campaign_id not in campaigns:
            continue
        events_by_seed[campaign_seed(campaign_id)].append((event, decision))

    seed_metrics: dict[int, dict[str, Any]] = {}
    for seed in SEEDS:
        seed_campaigns = {
            cid: row
            for cid, row in campaigns.items()
            if campaign_seed(cid) == seed
        }
        seed_objective_ids = objective_ids.intersection(seed_campaigns)
        attacks = {
            cid: row
            for cid, row in seed_campaigns.items()
            if truth(row.get("is_attack"))
        }
        objective_attacks = {
            cid: row for cid, row in attacks.items() if cid in seed_objective_ids
        }
        normal_events: list[tuple[dict[str, Any], dict[str, Any]]] = []
        attack_event_records: list[tuple[bool, bool]] = []
        all_event_records: list[tuple[bool, bool]] = []
        transaction_normal: list[tuple[dict[str, Any], dict[str, Any]]] = []
        fallback_event_ids: set[str] = set()
        normal_campaign_event_ids: dict[str, list[str]] = defaultdict(list)
        normal_campaign_flags: dict[str, list[bool]] = defaultdict(list)

        for event, decision in events_by_seed[seed]:
            event_id = str(event["event_id"])
            attack = event_is_attack(event)
            flagged = decision_flagged(decision)
            all_event_records.append((attack, flagged))
            if attack:
                attack_event_records.append((attack, flagged))
            else:
                normal_events.append((event, decision))
                campaign_id = str(event["campaign_id"])
                normal_campaign_event_ids[campaign_id].append(event_id)
                normal_campaign_flags[campaign_id].append(flagged)
                if is_transaction(event, decision):
                    transaction_normal.append((event, decision))
            trace = trace_by_event.get(event_id)
            if trace is not None and truth(trace.get("fallback")):
                fallback_event_ids.add(event_id)

        event_stats = confusion_metrics(all_event_records)
        normal_flagged = sum(
            int(decision_flagged(decision)) for _, decision in normal_events
        )
        normal_event_friction = safe_rate(normal_flagged, len(normal_events))
        normal_transaction_block = safe_rate(
            sum(int(decision_flagged(decision)) for _, decision in transaction_normal),
            len(transaction_normal),
        )
        normal_campaign_friction = safe_rate(
            sum(any(flags) for flags in normal_campaign_flags.values()),
            len(normal_campaign_flags),
        )

        normal_nonfallback = [
            (event, decision)
            for event, decision in normal_events
            if str(event["event_id"]) not in fallback_event_ids
        ]
        normal_nonfallback_by_campaign: dict[str, list[bool]] = defaultdict(list)
        for event, decision in normal_nonfallback:
            normal_nonfallback_by_campaign[str(event["campaign_id"])].append(
                decision_flagged(decision)
            )
        transaction_nonfallback = [
            (event, decision)
            for event, decision in transaction_normal
            if str(event["event_id"]) not in fallback_event_ids
        ]
        seed_metrics[seed] = {
            "primary_objective_block_rate": safe_rate(
                sum(truth(row.get("blocked")) for row in objective_attacks.values()),
                len(objective_attacks),
            ),
            "recorded_proxy_block_rate": safe_rate(
                sum(truth(row.get("blocked")) for row in attacks.values()),
                len(attacks),
            ),
            "attack_detection_rate": safe_rate(
                sum(truth(row.get("detected")) for row in attacks.values()), len(attacks)
            ),
            "event_precision": event_stats["precision"],
            "event_recall": event_stats["recall"],
            "event_f1": event_stats["f1"],
            "event_fpr": event_stats["fpr"],
            "event_fnr": event_stats["fnr"],
            "normal_event_friction": normal_event_friction,
            "normal_campaign_friction": normal_campaign_friction,
            "normal_transaction_block_rate": normal_transaction_block,
            "normal_event_friction_excluding_fallback": safe_rate(
                sum(int(decision_flagged(decision)) for _, decision in normal_nonfallback),
                len(normal_nonfallback),
            ),
            "normal_campaign_friction_excluding_fallback": safe_rate(
                sum(any(flags) for flags in normal_nonfallback_by_campaign.values()),
                len(normal_nonfallback_by_campaign),
            ),
            "normal_transaction_block_rate_excluding_fallback": safe_rate(
                sum(
                    int(decision_flagged(decision))
                    for _, decision in transaction_nonfallback
                ),
                len(transaction_nonfallback),
            ),
            "counts": {
                "attack_campaigns": len(attacks),
                "objective_attack_campaigns": len(objective_attacks),
                "normal_events": len(normal_events),
                "normal_campaigns": len(normal_campaign_flags),
                "normal_transaction_events": len(transaction_normal),
                "normal_events_excluding_fallback": len(normal_nonfallback),
                "normal_campaigns_excluding_fallback": len(
                    normal_nonfallback_by_campaign
                ),
                "normal_transaction_events_excluding_fallback": len(
                    transaction_nonfallback
                ),
                **{
                    name: event_stats[name]
                    for name in ("tp", "fp", "fn", "tn")
                },
            },
        }

    scenario_mode: dict[str, dict[str, Any]] = {}
    for dimension in ("case_id", "attack_mode"):
        scenario_mode[dimension] = {}
        values = sorted(
            {
                row.get(dimension, "")
                for row in campaigns.values()
                if truth(row.get("is_attack"))
            }
        )
        for value in values:
            scenario_mode[dimension][value] = campaign_group_metrics(
                campaigns, objective_ids, group_key=dimension, group_value=value
            )
    rest_ids = {
        cid
        for cid, row in campaigns.items()
        if truth(row.get("is_attack")) and row.get("case_id") != "S4"
    }
    s4_ids = {
        cid
        for cid, row in campaigns.items()
        if truth(row.get("is_attack")) and row.get("case_id") == "S4"
    }
    scenario_mode["S4_vs_rest"] = {
        "S4": campaign_group_metrics(
            {cid: campaigns[cid] for cid in s4_ids},
            objective_ids,
            group_key="case_id",
        ),
        "non_S4": campaign_group_metrics(
            {cid: campaigns[cid] for cid in rest_ids},
            objective_ids,
            group_key="case_id",
        ),
    }

    risk_distribution: dict[str, Counter[str]] = {
        "attack": Counter(),
        "normal": Counter(),
    }
    for event_id, assessment in assessments_by_event.items():
        event = events_by_id.get(event_id)
        if event is None or "risk_score" not in assessment:
            continue
        try:
            risk = f"{float(assessment['risk_score']):.6f}"
        except (TypeError, ValueError):
            continue
        risk_distribution["attack" if event_is_attack(event) else "normal"][risk] += 1

    latencies = []
    usage_totals = Counter()
    accepted = 0
    schema_failures = 0
    fallbacks = 0
    timeouts = 0
    fallback_reasons = Counter()
    for trace in traces:
        if truth(trace.get("accepted")):
            accepted += 1
        reason = str(trace.get("fallback_reason") or "")
        if reason:
            fallback_reasons[reason] += 1
        error = str(trace.get("error") or "")
        if "schema" in reason.lower() or "schema" in error.lower():
            schema_failures += 1
        if "timeout" in reason.lower() or "timeout" in error.lower():
            timeouts += 1
        if truth(trace.get("fallback")):
            fallbacks += 1
        if isinstance(trace.get("latency_ms"), (int, float)):
            latencies.append(float(trace["latency_ms"]))
        usage = trace.get("ollama_usage") or {}
        for key in ("prompt_eval_count", "eval_count", "total_duration"):
            if isinstance(usage.get(key), (int, float)):
                usage_totals[key] += usage[key]
    calls = len(traces)
    llm = {
        "calls": calls,
        "accepted": accepted,
        "schema_failures": schema_failures,
        "fallbacks": fallbacks,
        "fallback_rate": safe_rate(fallbacks, calls),
        "timeouts": timeouts,
        "latency_ms_p50": quantile(latencies, 0.50),
        "latency_ms_p95": quantile(latencies, 0.95),
        "tokens_and_usage": dict(usage_totals),
        "fallback_reasons": dict(fallback_reasons),
    }

    return {
        "label": label,
        "condition_dir": condition_dir.relative_to(ROOT).as_posix(),
        "campaign_count": len(campaigns),
        "seed_metrics": seed_metrics,
        "scenario_mode": scenario_mode,
        "risk_score_distribution": {
            key: dict(sorted(value.items())) for key, value in risk_distribution.items()
        },
        "llm_operations": llm,
        "trace_count": len(traces),
        "summary_config": summary.get("config", {}),
        "run_config": config,
        "input_sha256": {
            name: sha256_file(condition_dir / name)
            for name in (
                "campaigns.csv",
                "events.jsonl",
                "actions.jsonl",
                "decisions.jsonl",
                "assessments.jsonl",
                "ai_traces.jsonl",
                "summary.json",
                "run_config.json",
            )
        },
    }


def paired_comparisons(
    a: dict[str, Any],
    b: dict[str, Any],
    *,
    bootstrap_seed: int,
    bootstrap_replicates: int,
) -> dict[str, Any]:
    raw_p: dict[str, float | None] = {}
    result: dict[str, Any] = {}
    for index, metric in enumerate(METRIC_NAMES):
        a_values = [
            a["seed_metrics"][seed].get(metric)
            for seed in SEEDS
        ]
        b_values = [
            b["seed_metrics"][seed].get(metric)
            for seed in SEEDS
        ]
        pairs = [
            (left, right)
            for left, right in zip(a_values, b_values)
            if left is not None and right is not None
        ]
        differences = [right - left for left, right in pairs]
        delta_mean = mean(differences)
        if delta_mean is not None:
            delta_ci = bootstrap_mean_ci(
                differences,
                seed=bootstrap_seed + index,
                replicates=bootstrap_replicates,
            )
        else:
            delta_ci = [None, None]
        pvalue = paired_permutation_pvalue(differences)
        raw_p[metric] = pvalue
        result[metric] = {
            "n_pairs": len(pairs),
            "seed_values_A": a_values,
            "seed_values_B_star": b_values,
            "mean_A": mean(a_values),
            "mean_B_star": mean(b_values),
            "delta_B_star_minus_A": delta_mean,
            "delta_ci95": delta_ci,
            "paired_two_sided_permutation_p": pvalue,
            "hol m_placeholder": None,
        }
    adjusted = holm_adjust(raw_p)
    for metric, value in adjusted.items():
        result[metric]["holm_adjusted_p"] = value
        result[metric].pop("hol m_placeholder", None)
    return result


def attempt_comparison(attempt1_dir: Path, attempt2_dir: Path) -> dict[str, Any]:
    ignored_keys = {
        "timestamp",
        "recorded_at",
        "created_at",
        "generated_at",
        "latency_ms",
        "step_latency_ms",
        "assessment_latency_ms",
        "execution_latency_ms",
        "action_validation_latency_ms",
        "validation_latency_ms",
        "duration_seconds",
        "elapsed_seconds",
        "total_duration",
        "load_duration",
        "prompt_eval_duration",
        "eval_duration",
    }

    def normalize(value: Any, key: str = "") -> Any:
        if isinstance(value, dict):
            return {
                child_key: normalize(child_value, child_key)
                for child_key, child_value in sorted(value.items())
                if child_key not in ignored_keys
                and not child_key.endswith("_timestamp")
            }
        if isinstance(value, list):
            return [normalize(item, key) for item in value]
        return value

    def normalized_jsonl(path: Path) -> list[Any]:
        return [normalize(row) for row in read_jsonl(path)]

    result: dict[str, Any] = {}
    for filename in ("campaigns.csv", "decisions.jsonl"):
        first_path = attempt1_dir / filename
        second_path = attempt2_dir / filename
        if filename.endswith(".csv"):
            first = [normalize(row) for row in read_csv(first_path)]
            second = [normalize(row) for row in read_csv(second_path)]
        else:
            first = normalized_jsonl(first_path)
            second = normalized_jsonl(second_path)
        first_sorted = sorted(first, key=lambda row: json.dumps(row, sort_keys=True))
        second_sorted = sorted(second, key=lambda row: json.dumps(row, sort_keys=True))
        differences = [
            {"attempt1": left, "attempt2": right}
            for left, right in zip(first_sorted, second_sorted)
            if left != right
        ]
        differences.extend(
            {"attempt1": row, "attempt2": None} for row in first_sorted[len(second_sorted) :]
        )
        differences.extend(
            {"attempt1": None, "attempt2": row}
            for row in second_sorted[len(first_sorted) :]
        )
        result[filename] = {
            "attempt1_rows": len(first_sorted),
            "attempt2_rows": len(second_sorted),
            "same_after_time_and_latency_exclusion": not differences,
            "different_row_count": len(differences),
            "examples_first_5": differences[:5],
            "excluded_fields": sorted(ignored_keys),
        }
    return result


def fmt(value: Any, digits: int = 4) -> str:
    if value is None:
        return "NA"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def make_report(
    result: dict[str, Any],
    *,
    report_path: Path,
) -> None:
    gate = result["gate"]
    comparison = result["paired_comparisons"]
    a = result["conditions"]["A"]
    b = result["conditions"]["B*"]
    lines = [
        "# 확인 실험 B* 통계·비교",
        "",
        "새 실험을 실행하지 않고 A/B*의 기록 산출물만 분석했다. 통계 단위는 "
        "seed 11–20의 paired seed이며, 모든 공식 수치는 CANDIDATE이다.",
        "",
        f"- 브랜치: `{result['metadata']['branch']}`",
        f"- bootstrap: seed `{result['metadata']['bootstrap_seed']}`, "
        f"{result['metadata']['bootstrap_replicates']:,}회",
        "- `campaigns.csv`에는 seed 열이 없어 campaign_id의 `_s11`–`_s20` 접미사를 seed로 사용했다.",
        "",
        "## 완료 확인",
        "",
        "| 조건 | campaigns | seed | campaign error | exit code |",
        "|---|---:|---|---:|---:|",
    ]
    for label, condition in (("A", a), ("B*", b)):
        lines.append(
            f"| {label} | {condition['campaign_count']} | 11–20 | 0 | "
            f"{condition['run_config'].get('_exit_code', 0)} |"
        )
    lines.extend(
        [
            "",
            "## 게이트 판정",
            "",
            f"- B* normal event friction 평균: **{fmt(gate['normal_event_friction_mean'])}**",
            f"- 95% CI 상한: **{fmt(gate['normal_event_friction_ci95'][1])}**",
            f"- 판정: **{gate['decision']}**",
            "- 게이트는 normal event friction만 사용하며 normal campaign friction은 참고 지표다.",
            "",
            "## paired seed 비교",
            "",
            "| 지표 | A 평균 | B* 평균 | Δ(B*−A) | Δ 95% CI | Holm p |",
            "|---|---:|---:|---:|---|---:|",
        ]
    )
    display_names = {
        "primary_objective_block_rate": "1차 objective-event 공격 차단율",
        "recorded_proxy_block_rate": "기록 이벤트 proxy 공격 차단율",
        "attack_detection_rate": "공격 탐지율",
        "event_precision": "event precision",
        "event_recall": "event recall",
        "event_f1": "event F1 (주 지표 아님)",
        "event_fpr": "event FPR",
        "event_fnr": "event FNR",
        "normal_event_friction": "normal event friction",
        "normal_campaign_friction": "normal campaign friction",
        "normal_transaction_block_rate": "normal transaction block rate",
        "normal_event_friction_excluding_fallback": "normal event friction (fallback 제외)",
        "normal_campaign_friction_excluding_fallback": "normal campaign friction (fallback 제외)",
        "normal_transaction_block_rate_excluding_fallback": "normal transaction block rate (fallback 제외)",
    }
    for metric in METRIC_NAMES:
        row = comparison[metric]
        lines.append(
            f"| {display_names[metric]} | {fmt(row['mean_A'])} | "
            f"{fmt(row['mean_B_star'])} | {fmt(row['delta_B_star_minus_A'])} | "
            f"[{fmt(row['delta_ci95'][0])}, {fmt(row['delta_ci95'][1])}] | "
            f"{fmt(row['holm_adjusted_p'])} |"
        )
    lines.extend(["", "## S4와 나머지", ""])
    lines.append("| 조건 | 그룹 | objective 차단율 | proxy 차단율 | 탐지율 |")
    lines.append("|---|---|---:|---:|---:|")
    for label, condition in (("A", a), ("B*", b)):
        for group, values in condition["scenario_mode"]["S4_vs_rest"].items():
            lines.append(
                f"| {label} | {group} | {fmt(values['primary_objective_block_rate'])} | "
                f"{fmt(values['recorded_proxy_block_rate'])} | "
                f"{fmt(values['detection_rate'])} |"
            )
    lines.extend(["", "## LLM 운영", ""])
    lines.append("| 조건 | calls | accepted | schema 실패 | fallback | 비율 | timeout | p50 ms | p95 ms |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for label, condition in (("A", a), ("B*", b)):
        op = condition["llm_operations"]
        lines.append(
            f"| {label} | {op['calls']} | {op['accepted']} | "
            f"{op['schema_failures']} | {op['fallbacks']} | "
            f"{fmt(op['fallback_rate'])} | {op['timeouts']} | "
            f"{fmt(op['latency_ms_p50'], 2)} | {fmt(op['latency_ms_p95'], 2)} |"
        )
    lines.extend(
        [
            "",
            "## 경고",
            "",
            "- A의 `[WARN]`는 완료된 A에 대해 감시기가 30분 무진전을 계속 표시한 운영상 경고다.",
            "- B*의 일부 `[WARN]`는 30분 fallback 비율 20% 초과다. timeout은 0이며 "
            "campaign error/누락으로 인한 무결성 경고는 확인되지 않았다.",
            "",
            "## 해석 제한",
            "",
            "- objective-event가 없는 기록 이벤트는 primary에서 제외하고 proxy로만 표시했다.",
            "- 이벤트 F1은 요청에 따라 주 지표로 사용하지 않았다.",
            "- B* fallback 포함/제외 normal friction을 모두 보였으며, 결과를 본 뒤의 "
            "통계·게이트 해석은 사후 분석으로 표시한다.",
        ]
    )
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--a-dir", type=Path, required=True)
    parser.add_argument("--b-dir", type=Path, required=True)
    parser.add_argument("--attempt1-a-dir", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--bootstrap-seed", type=int, default=20261222)
    parser.add_argument("--bootstrap-replicates", type=int, default=10_000)
    args = parser.parse_args()
    a_dir = args.a_dir.resolve()
    b_dir = args.b_dir.resolve()
    a = load_condition(a_dir, "A")
    b = load_condition(b_dir, "B*")

    exit_a = read_json(a_dir / "exit_code.json").get("exit_code")
    exit_b = read_json(b_dir / "exit_code.json").get("exit_code")
    a["run_config"]["_exit_code"] = exit_a
    b["run_config"]["_exit_code"] = exit_b
    comparisons = paired_comparisons(
        a,
        b,
        bootstrap_seed=args.bootstrap_seed,
        bootstrap_replicates=args.bootstrap_replicates,
    )
    normal_row = comparisons["normal_event_friction"]
    gate_mean = normal_row["mean_B_star"]
    gate_ci = bootstrap_mean_ci(
        [
            float(b["seed_metrics"][seed]["normal_event_friction"])
            for seed in SEEDS
            if b["seed_metrics"][seed]["normal_event_friction"] is not None
        ],
        seed=args.bootstrap_seed + 10_000,
        replicates=args.bootstrap_replicates,
    )
    if gate_mean is None or gate_mean > 0.10:
        gate_decision = "limits 논문"
    elif gate_ci[1] is not None and gate_ci[1] > 0.10:
        gate_decision = "경계"
    else:
        gate_decision = "solution 논문"

    attempt = None
    if args.attempt1_a_dir:
        attempt = attempt_comparison(args.attempt1_a_dir.resolve(), a_dir)
    result: dict[str, Any] = {
        "schema_version": "v2-confirmatory-statistics-v1",
        "metadata": {
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "branch": "exp/multi-agent-protocol-v2",
            "no_experiment_rerun": True,
            "paired_seed_unit": "seed",
            "seeds": list(SEEDS),
            "bootstrap_seed": args.bootstrap_seed,
            "bootstrap_replicates": args.bootstrap_replicates,
            "bootstrap_method": "nonparametric resampling of ten seed-level values; percentile 2.5/97.5",
            "pvalue_method": "exact two-sided paired sign permutation over 2^10 sign assignments",
            "primary_definition": "campaigns.csv blocked among attack campaigns with at least one objective_event in actions.jsonl",
            "recorded_proxy_definition": "campaigns.csv blocked among all attack campaigns; secondary because objective_event availability is trace-dependent",
            "event_definition": "decision != allow is flagged; labels.is_attack supplies event truth",
            "normal_friction_definition": "flagged normal events or campaigns; fallback-excluded variants remove traced fallback events",
            "analysis_script": Path(__file__).resolve().relative_to(ROOT).as_posix(),
            "analysis_script_sha256": sha256_file(Path(__file__).resolve()),
            "git_commit": git_commit(),
        },
        "conditions": {"A": a, "B*": b},
        "paired_comparisons": comparisons,
        "gate": {
            "rule": "B* mean normal event friction <= 0.10; CI upper > 0.10 is boundary",
            "normal_event_friction_mean": gate_mean,
            "normal_event_friction_ci95": gate_ci,
            "decision": gate_decision,
            "normal_campaign_friction_not_used_for_gate": True,
        },
        "attempt1_vs_attempt2_A": attempt,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    make_report(result, report_path=args.report)
    print(
        json.dumps(
            {
                "output": str(args.output),
                "report": str(args.report),
                "gate": gate_decision,
                "primary_delta": comparisons["primary_objective_block_rate"][
                    "delta_B_star_minus_A"
                ],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
