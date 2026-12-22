from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def selected_threshold(data: dict[str, Any]) -> dict[str, Any]:
    analysis = data["analysis"]
    return {
        "variant": analysis["variant"],
        "candidate_evaluation": analysis["candidate_evaluation"],
        "per_threshold": analysis["per_threshold"],
    }


def replay_core(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "join": data["join"],
        "comparison": data["comparison_to_saved_decisions"],
        "per_seed": data["per_seed"],
        "records": data["records"],
    }


def paired_core(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": data["schema_version"],
        "matrix_kind": data["matrix_kind"],
        "baseline": data["baseline"],
        "metrics": data["metrics"],
        "comparisons": data["comparisons"],
        "warnings": data["warnings"],
        "statistical_contract": data["statistical_contract"],
        "synthetic_data_only": data["synthetic_data_only"],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--saved-threshold", type=Path, required=True)
    parser.add_argument("--new-threshold", type=Path, required=True)
    parser.add_argument("--saved-replay-a", type=Path, required=True)
    parser.add_argument("--new-replay-a", type=Path, required=True)
    parser.add_argument("--saved-replay-b", type=Path, required=True)
    parser.add_argument("--new-replay-b", type=Path, required=True)
    parser.add_argument("--saved-paired", type=Path, required=True)
    parser.add_argument("--new-paired", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    saved_threshold = selected_threshold(load(args.saved_threshold))
    new_threshold = selected_threshold(load(args.new_threshold))
    saved_a = replay_core(load(args.saved_replay_a))
    new_a = replay_core(load(args.new_replay_a))
    saved_b = replay_core(load(args.saved_replay_b))
    new_b = replay_core(load(args.new_replay_b))
    saved_paired = paired_core(load(args.saved_paired))
    new_paired = paired_core(load(args.new_paired))
    checks = {
        "threshold_analysis_match": saved_threshold == new_threshold,
        "replay_A_match": saved_a == new_a,
        "replay_B_match": saved_b == new_b,
        "paired_statistics_match": saved_paired == new_paired,
    }
    result = {
        "schema_version": "v2-10seed-reproduction-check-v1",
        "checks": checks,
        "all_match": all(checks.values()),
        "compared": {
            "threshold": [str(args.saved_threshold), str(args.new_threshold)],
            "replay_A": [str(args.saved_replay_a), str(args.new_replay_a)],
            "replay_B": [str(args.saved_replay_b), str(args.new_replay_b)],
            "paired_statistics": [str(args.saved_paired), str(args.new_paired)],
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["all_match"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
