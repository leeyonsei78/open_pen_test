"""Compare placement results while retaining gate and fallback evidence."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def _json(path: Path, default: Any) -> Any:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def _jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def summarize(root: Path) -> dict[str, Any]:
    manifest = _json(root / "placement_manifest.json", {})
    rows = []
    for run in manifest.get("runs", []):
        output = Path(run["output"])
        summary = _json(output / "summary.json", {})
        traces = [row for row in _jsonl(output / "ai_traces.jsonl") if row.get("role") == "defender"]
        calls = sum(bool(row.get("gate_called")) for row in traces)
        skips = sum(bool(row.get("gate_skipped")) for row in traces)
        fallbacks = sum(bool(row.get("fallback")) for row in traces)
        latencies = [
            float(row["latency_ms"])
            for row in traces
            if row.get("gate_called") and isinstance(row.get("latency_ms"), (int, float))
        ]
        rows.append(
            {
                "placement": run["placement"],
                "returncode": run["returncode"],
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
                "gate_calls": calls,
                "accepted": sum(bool(row.get("accepted")) for row in traces),
                "gate_skips": skips,
                "fallbacks": fallbacks,
                "fallback_rate": round(fallbacks / calls, 6) if calls else 0.0,
                "mean_latency_ms": round(sum(latencies) / len(latencies), 3) if latencies else None,
                "p95_latency_ms": (
                    round(
                        sorted(latencies)[
                            int(round((len(latencies) - 1) * 0.95))
                        ],
                        3,
                    )
                    if latencies
                    else None
                ),
            }
        )
    return {
        "schema_version": "placement-matrix-comparison-v1",
        "manifest": manifest,
        "placements": rows,
        "synthetic_data_only": True,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    report = summarize(args.input)
    output = args.output or args.input / "comparison.json"
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Comparison written to {output}")
    print("| placement | block | detect | friction | PR-AUC | F1 | calls | accepted | skips | fallback | mean ms | p95 ms |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for row in report["placements"]:
        print(
            f"| {row['placement']} | {row['attack_block_rate']} | "
            f"{row['attack_detection_rate']} | {row['normal_friction_rate']} | "
            f"{row['event_pr_auc']} | {row['event_f1']} | {row['gate_calls']} | "
            f"{row['accepted']} | {row['gate_skips']} | "
            f"{row['fallback_rate']} | {row['mean_latency_ms']} | "
            f"{row['p95_latency_ms']} |"
        )


if __name__ == "__main__":
    main()
