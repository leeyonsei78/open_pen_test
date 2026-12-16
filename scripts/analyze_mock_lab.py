"""Summarize attack, defense, verification, and AI-latency traces.

This script only reads synthetic mock-lab artifacts. It deliberately produces
summary findings rather than making a production security decision.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
from collections import Counter
from pathlib import Path
from typing import Any


def _jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _csv(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round((len(ordered) - 1) * fraction)))
    return round(ordered[index], 3)


def _role_summary(traces: list[dict[str, Any]], role: str) -> dict[str, Any]:
    rows = [row for row in traces if row.get("role") == role]
    latencies = [
        float(row["latency_ms"])
        for row in rows
        if isinstance(row.get("latency_ms"), (int, float))
    ]
    usage_keys = (
        "prompt_eval_count",
        "eval_count",
        "load_duration",
        "prompt_eval_duration",
        "eval_duration",
        "total_duration",
    )
    usage = {
        key: sum(
            int(row.get("ollama_usage", {}).get(key, 0))
            for row in rows
        )
        for key in usage_keys
    }
    errors = Counter(
        str(row.get("error"))
        for row in rows
        if row.get("error")
    )
    has_gate_fields = any(
        "gate_called" in row or "gate_skipped" in row for row in rows
    )
    calls = (
        sum(bool(row.get("gate_called")) for row in rows)
        if has_gate_fields
        else len(rows)
    )
    gate_skips = (
        sum(bool(row.get("gate_skipped")) for row in rows)
        if has_gate_fields
        else 0
    )
    fallbacks = sum(bool(row.get("fallback")) for row in rows)
    return {
        "records": len(rows),
        "calls": calls,
        "gate_skips": gate_skips,
        "accepted": sum(bool(row.get("accepted")) for row in rows),
        "fallbacks": fallbacks,
        "fallback_rate": round(
            fallbacks / calls, 6
        )
        if calls
        else 0.0,
        "timeout_count": sum(
            "timeout" in str(row.get("error", "")).lower() for row in rows
        ),
        "latency_ms": {
            "total": round(sum(latencies), 3),
            "mean": round(statistics.mean(latencies), 3) if latencies else None,
            "median": round(statistics.median(latencies), 3) if latencies else None,
            "p95": _percentile(latencies, 0.95),
            "max": round(max(latencies), 3) if latencies else None,
        },
        "ollama_usage": usage,
        "models": dict(Counter(str(row.get("model")) for row in rows)),
        "fallback_reasons": dict(
            Counter(str(row.get("fallback_reason")) for row in rows if row.get("fallback"))
        ),
        "gate_reasons": dict(
            Counter(str(row.get("gate_reason")) for row in rows if row.get("gate_reason"))
        ),
        "errors": dict(errors),
    }


def analyze(input_dir: Path) -> dict[str, Any]:
    summary = json.loads((input_dir / "summary.json").read_text(encoding="utf-8"))
    config = json.loads((input_dir / "run_config.json").read_text(encoding="utf-8"))
    traces = _jsonl(input_dir / "ai_traces.jsonl")
    decisions = _jsonl(input_dir / "decisions.jsonl")
    actions_log = _jsonl(input_dir / "actions.jsonl")
    campaigns = _csv(input_dir / "campaigns.csv")

    actions = Counter(
        str(row.get("action", {}).get("action"))
        for row in actions_log
        if isinstance(row.get("action"), dict)
    )
    action_sources = Counter(
        str(row.get("action_source"))
        for row in actions_log
        if row.get("action_source")
    )
    search_stages = Counter(
        str(row.get("attack_search_stage"))
        for row in actions_log
        if row.get("attack_search_stage")
    )
    defense_decisions = Counter(
        str(row.get("decision"))
        for row in decisions
        if row.get("decision")
    )
    weaknesses = Counter(
        str(row.get("mock_response", {}).get("mock_weakness"))
        for row in decisions
        if isinstance(row.get("mock_response"), dict)
        and row.get("mock_response", {}).get("mock_weakness")
    )
    findings: list[dict[str, Any]] = []
    defender = _role_summary(traces, "defender")
    attacker = _role_summary(traces, "attacker")
    if defender["timeout_count"]:
        findings.append(
            {
                "severity": "high",
                "type": "defender_latency",
                "message": (
                    "Defender LLM timeouts caused fallback decisions; "
                    "measure rules+ML fallback separately from LLM defense."
                ),
            }
        )
    if attacker["fallbacks"]:
        findings.append(
            {
                "severity": "medium",
                "type": "attacker_schema_or_transport",
                "message": (
                    "Attacker proposals fell back; inspect schema errors before "
                    "calling the behavior a pure LLM attack."
                ),
            }
        )
    if weaknesses:
        findings.append(
            {
                "severity": "high",
                "type": "verified_mock_weakness",
                "message": "A mock weakness signal was observed; review its event and action trace.",
                "weaknesses": dict(weaknesses),
            }
        )

    return {
        "analysis_schema_version": "mock-lab-analysis-v1",
        "input_dir": str(input_dir),
        "config": {
            "campaign_version": config.get("campaign_version"),
            "seeds": config.get("seeds"),
            "attack_modes": config.get("attack_modes"),
            "llm_mode": config.get("llm_mode"),
            "attacker_llm_model": config.get("attacker_llm_model"),
            "llm_timeout": config.get("llm_timeout"),
            "llm_gate_mode": config.get("llm_gate_mode"),
            "llm_boundary_margin": config.get("llm_boundary_margin"),
            "llm_placement": config.get("llm_placement"),
            "training_cases": config.get("training_cases"),
            "time_regime": config.get("time_regime"),
            "service_topology": config.get("service_topology"),
            "action_trace": config.get("action_trace"),
            "ai_trace": config.get("ai_trace"),
        },
        "campaign_summary": {
            key: summary.get(key)
            for key in (
                "campaigns_total",
                "attack_campaigns",
                "normal_campaigns",
                "attack_successes",
                "attack_block_rate",
                "attack_detection_rate",
                "normal_friction_rate",
                "event_precision",
                "event_recall",
                "event_f1",
                "event_pr_auc",
                "event_mcc",
                "event_fpr",
                "event_fnr",
                "alert_events",
                "alert_rate",
                "alerts_per_1000_events",
                "campaign_errors",
            )
        },
        "binomial_confidence_intervals": summary.get(
            "binomial_confidence_intervals", {}
        ),
        "risk_calibration": summary.get("risk_calibration", {}),
        "attacker_ai": attacker,
        "defender_ai": defender,
        "holdout_breakdown": summary.get("holdout_breakdown", {}),
        "scenario_breakdown": summary.get("scenario_breakdown", {}),
        "subgroup_breakdown": summary.get("subgroup_breakdown", {}),
        "confidence_intervals": summary.get("confidence_intervals", {}),
        "evaluation_contract": summary.get("evaluation_contract", {}),
        "attack_behavior": {
            "action_trace_records": len(actions_log),
            "action_statuses": dict(
                Counter(str(row.get("action_status")) for row in actions_log)
            ),
            "action_types": dict(actions),
            "action_sources": dict(action_sources),
            "search_stages": dict(search_stages),
            "verified_weaknesses": dict(weaknesses),
        },
        "outcome_rubric": {
            "version": summary.get("outcome_tiers", {}).get("rubric_version"),
            "tiers": summary.get("outcome_tiers", {}).get("tiers"),
            "actionable_exploit_rate": summary.get("outcome_tiers", {}).get(
                "actionable_exploit_rate"
            ),
            "decoy_rate": summary.get("outcome_tiers", {}).get("decoy_rate"),
            "bypass_only_rate": summary.get("outcome_tiers", {}).get(
                "bypass_only_rate"
            ),
            "actionability_gap": summary.get("outcome_tiers", {}).get(
                "actionability_gap"
            ),
        },
        "defense_behavior": {
            "decisions": dict(defense_decisions),
            "human_review_count": sum(
                row.get("decision") == "human_review" for row in decisions
            ),
            "executed_count": sum(bool(row.get("executed")) for row in decisions),
        },
        "campaign_records": len(campaigns),
        "trace_records": len(traces),
        "findings": findings,
    }


def _markdown(report: dict[str, Any]) -> str:
    campaign = report["campaign_summary"]
    attacker = report["attacker_ai"]
    defender = report["defender_ai"]
    lines = [
        "# Mock-lab 공격·방어 분석",
        "",
        "> 합성 mock-lab 기록의 관찰 요약이다. 운영 보안판단이나 취약점 확정이 아니다.",
        "",
        "## 캠페인",
        "",
        "| 항목 | 값 |",
        "|---|---:|",
    ]
    for key, value in campaign.items():
        lines.append(f"| {key} | {value} |")
    lines.extend(
        [
            "",
            "## Holdout·subgroup·신뢰구간",
            "",
            "```json",
            json.dumps(
                {
                    "holdout_breakdown": report["holdout_breakdown"],
                    "subgroup_breakdown": report["subgroup_breakdown"],
                    "confidence_intervals": report["confidence_intervals"],
                    "binomial_confidence_intervals": report[
                        "binomial_confidence_intervals"
                    ],
                    "risk_calibration": report["risk_calibration"],
                    "evaluation_contract": report["evaluation_contract"],
                },
                ensure_ascii=False,
                indent=2,
            ),
            "```",
            "",
            "## AI latency와 fallback",
            "",
            "| 역할 | 호출 | gate skip | fallback | timeout | mean ms | p95 ms |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for role, item in (("attacker", attacker), ("defender", defender)):
        lines.append(
            f"| {role} | {item['calls']} | {item['gate_skips']} | "
            f"{item['fallbacks']} | "
            f"{item['timeout_count']} | {item['latency_ms']['mean']} | "
            f"{item['latency_ms']['p95']} |"
        )
    lines.extend(
        [
            "",
            "## 판정 등급 (`outcome-rubric-v1`)",
            "",
            "| 항목 | 값 |",
            "|---|---:|",
        ]
    )
    for key, value in (report.get("outcome_rubric") or {}).items():
        if isinstance(value, (dict, list)):
            value = json.dumps(value, ensure_ascii=False)
        lines.append(f"| {key} | {value} |")
    lines.extend(
        [
            "",
            "## 공격 행동",
            "",
            "```json",
            json.dumps(report["attack_behavior"], ensure_ascii=False, indent=2),
            "```",
            "",
            "## 방어 행동",
            "",
            "```json",
            json.dumps(report["defense_behavior"], ensure_ascii=False, indent=2),
            "```",
            "",
            "## 관찰 findings",
            "",
        ]
    )
    for finding in report["findings"] or [{"severity": "info", "message": "특이사항 없음"}]:
        lines.append(f"- **{finding['severity']}**: {finding['message']}")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    report = analyze(args.input)
    output = args.output or args.input / "analysis.json"
    output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    output.with_name("analysis.md").write_text(
        _markdown(report), encoding="utf-8"
    )
    print(f"Analysis written to {output} and {output.with_name('analysis.md')}")


if __name__ == "__main__":
    main()
