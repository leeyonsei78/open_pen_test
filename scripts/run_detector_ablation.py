"""Run a reproducible rules/ML weight ablation in the Docker mock-lab."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
from pathlib import Path


def _slug(value: float) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", str(value))


def _commit() -> str | None:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        check=False,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip() or None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--weights", default="0,0.45,1")
    parser.add_argument("--output-root", type=Path, default=Path("results/detector_ablation"))
    parser.add_argument("--cases", default="S1,S2,S3,S4,S5,S6,S8,S9")
    parser.add_argument("--bypass-cases", default="S7_BYPASS")
    parser.add_argument("--training-cases", default="S1,S2,S3")
    parser.add_argument("--campaigns", type=int, default=1)
    parser.add_argument("--normal-campaigns", type=int, default=1)
    parser.add_argument("--seeds", default="1,2,3,4,5,6,7,8,9,10")
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--budget", type=int, default=20)
    parser.add_argument("--delay-ms", type=int, default=0)
    parser.add_argument("--time-regime", choices=("baseline", "drifted"), default="baseline")
    args = parser.parse_args()

    weights = [float(item.strip()) for item in args.weights.split(",") if item.strip()]
    if not weights or any(weight < 0 or weight > 1 for weight in weights):
        raise SystemExit("--weights must contain values between 0 and 1")
    args.output_root.mkdir(parents=True, exist_ok=True)
    commit = _commit()
    manifest = {
        "schema_version": "detector-ablation-v1",
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "git_commit": commit,
        "fixed_conditions": {
            "cases": args.cases,
            "bypass_cases": args.bypass_cases,
            "training_cases": args.training_cases,
            "campaigns": args.campaigns,
            "normal_campaigns": args.normal_campaigns,
            "seeds": args.seeds,
            "workers": args.workers,
            "budget": args.budget,
            "delay_ms": args.delay_ms,
            "time_regime": args.time_regime,
            "llm_mode": "off",
        },
        "weights": weights,
        "runs": [],
        "synthetic_data_only": True,
    }

    for weight in weights:
        output = args.output_root / f"ml_weight_{_slug(weight)}"
        output.mkdir(parents=True, exist_ok=True)
        command = [
            "docker",
            "compose",
            "run",
            "--rm",
            "mock-ai-lab",
            "python",
            "-m",
            "finsec.mock_lab",
            "--output",
            output.as_posix(),
            "--cases",
            args.cases,
            "--bypass-cases",
            args.bypass_cases,
            "--training-cases",
            args.training_cases,
            "--campaigns",
            str(args.campaigns),
            "--normal-campaigns",
            str(args.normal_campaigns),
            "--seeds",
            args.seeds,
            "--workers",
            str(args.workers),
            "--budget",
            str(args.budget),
            "--delay-ms",
            str(args.delay_ms),
            "--llm-mode",
            "off",
            "--ml-weight",
            str(weight),
            "--time-regime",
            args.time_regime,
        ]
        started = dt.datetime.now(dt.timezone.utc)
        completed = subprocess.run(command, check=False)
        ended = dt.datetime.now(dt.timezone.utc)
        result = {
            "label": f"ml_weight_{weight}",
            "ml_weight": weight,
            "output": str(output),
            "command": command,
            "started_at": started.isoformat(),
            "ended_at": ended.isoformat(),
            "returncode": completed.returncode,
            "git_commit": commit,
        }
        manifest["runs"].append(result)
        (output / "ablation_run.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (args.output_root / "detector_manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    print(f"Detector manifest written to {args.output_root / 'detector_manifest.json'}")


if __name__ == "__main__":
    main()
