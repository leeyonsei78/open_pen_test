"""Summarize model-matrix results without hiding fallback or gate behavior."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def _load_json(path: Path, default: Any) -> Any:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def summarize(root: Path) -> dict[str, Any]:
    manifest = _load_json(root / "matrix_manifest.json", {})
    models: list[dict[str, Any]] = []
    for run in manifest.get("runs", []):
        output = Path(run["output"])
        summary = _load_json(output / "summary.json", {})
        traces = _load_jsonl(output / "ai_traces.jsonl")
        defender = [row for row in traces if row.get("role") == "defender"]
        calls = sum(bool(row.get("gate_called")) for row in defender)
        skips = sum(bool(row.get("gate_skipped")) for row in defender)
        fallbacks = sum(bool(row.get("fallback")) for row in defender)
        latencies = [
            float(row["latency_ms"])
            for row in defender
            if row.get("gate_called") and isinstance(row.get("latency_ms"), (int, float))
        ]
        models.append(
            {
                "model": run["model"],
                "returncode": run["returncode"],
                "campaigns": summary.get("campaigns_total"),
                "campaign_errors": summary.get("campaign_errors"),
                "attack_block_rate": summary.get("attack_block_rate"),
                "attack_detection_rate": summary.get("attack_detection_rate"),
                "normal_friction_rate": summary.get("normal_friction_rate"),
                "event_f1": summary.get("event_f1"),
                "event_pr_auc": summary.get("event_pr_auc"),
                "event_mcc": summary.get("event_mcc"),
                "event_fpr": summary.get("event_fpr"),
                "event_fnr": summary.get("event_fnr"),
                "alert_rate": summary.get("alert_rate"),
                "confidence_intervals": summary.get("confidence_intervals"),
                "holdout_breakdown": summary.get("holdout_breakdown"),
                "subgroup_breakdown": summary.get("subgroup_breakdown"),
                "defender_records": len(defender),
                "defender_calls": calls,
                "defender_accepted": sum(bool(row.get("accepted")) for row in defender),
                "defender_gate_skips": skips,
                "defender_fallbacks": fallbacks,
                "defender_fallback_rate": (
                    round(fallbacks / calls, 6) if calls else 0.0
                ),
                "defender_mean_latency_ms": (
                    round(sum(latencies) / len(latencies), 3) if latencies else None
                ),
                "defender_p95_latency_ms": (
                    sorted(latencies)[int(round((len(latencies) - 1) * 0.95))]
                    if latencies
                    else None
                ),
                "ai_trace": summary.get("ai_trace"),
            }
        )
    return {
        "schema_version": "model-matrix-comparison-v1",
        "manifest": manifest,
        "models": models,
        "synthetic_data_only": True,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    report = summarize(args.input)
    output = args.output or args.input / "comparison.json"
    output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"Comparison written to {output}")
    print("| model | campaigns | block | detect | PR-AUC | F1 | calls | accepted | skips | fallback | mean ms | p95 ms |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for row in report["models"]:
        print(
            f"| {row['model']} | {row['campaigns']} | "
            f"{row['attack_block_rate']} | {row['attack_detection_rate']} | "
            f"{row['event_pr_auc']} | {row['event_f1']} | {row['defender_calls']} | "
            f"{row['defender_accepted']} | {row['defender_gate_skips']} | "
            f"{row['defender_fallback_rate']} | "
            f"{row['defender_mean_latency_ms']} | {row['defender_p95_latency_ms']} |"
        )


if __name__ == "__main__":
    main()
