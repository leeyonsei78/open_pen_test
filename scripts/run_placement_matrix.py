"""Run the same synthetic lab at alternative defensive LLM placements.

Only a local Ollama endpoint is used. The mock financial services remain
schema-bound and loopback-only; this script never accepts a target URL.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
from pathlib import Path


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("_")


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
    parser.add_argument("--placements", default="inline,gated_advisor,async_soc")
    parser.add_argument("--model", default="qwen2.5:14b")
    parser.add_argument("--output-root", type=Path, default=Path("results/placement_matrix"))
    parser.add_argument("--cases", default="S1,S2,S3,S6,S8,S9")
    parser.add_argument("--bypass-cases", default="S7_BYPASS")
    parser.add_argument("--training-cases", default="S1,S2,S3")
    parser.add_argument("--campaigns", type=int, default=1)
    parser.add_argument("--normal-campaigns", type=int, default=1)
    parser.add_argument("--seeds", default="1,2,3,4,5")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--budget", type=int, default=20)
    parser.add_argument("--delay-ms", type=int, default=20)
    parser.add_argument("--llm-timeout", type=float, default=180.0)
    parser.add_argument("--gate-mode", choices=("all", "boundary"), default="boundary")
    parser.add_argument("--boundary-margin", type=float, default=0.10)
    parser.add_argument("--time-regime", choices=("baseline", "drifted"), default="baseline")
    parser.add_argument("--attack-modes", default="fixed,adaptive,fuzzer")
    args = parser.parse_args()

    args.output_root.mkdir(parents=True, exist_ok=True)
    placements = [item.strip() for item in args.placements.split(",") if item.strip()]
    manifest = {
        "schema_version": "placement-matrix-v1",
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "git_commit": _commit(),
        "fixed_conditions": {
            key: getattr(args, key.replace("-", "_"))
            for key in (
                "model",
                "cases",
                "bypass_cases",
                "training_cases",
                "campaigns",
                "normal_campaigns",
                "seeds",
                "workers",
                "budget",
                "delay_ms",
                "llm_timeout",
                "gate_mode",
                "boundary_margin",
                "time_regime",
                "attack_modes",
            )
        },
        "placements": placements,
        "runs": [],
        "synthetic_data_only": True,
    }

    for placement in placements:
        output = args.output_root / _slug(placement)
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
            "ollama",
            "--llm-timeout",
            str(args.llm_timeout),
            "--llm-gate-mode",
            args.gate_mode,
            "--llm-boundary-margin",
            str(args.boundary_margin),
            "--llm-placement",
            placement,
            "--time-regime",
            args.time_regime,
            "--attack-modes",
            args.attack_modes,
            "--defender-llm-model",
            args.model,
        ]
        started = dt.datetime.now(dt.timezone.utc)
        completed = subprocess.run(command, check=False)
        ended = dt.datetime.now(dt.timezone.utc)
        result = {
            "placement": placement,
            "output": str(output),
            "command": command,
            "started_at": started.isoformat(),
            "ended_at": ended.isoformat(),
            "returncode": completed.returncode,
            "git_commit": manifest["git_commit"],
        }
        manifest["runs"].append(result)
        (output / "placement_run.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (args.output_root / "placement_manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
        )

    print(f"Placement manifest written to {args.output_root / 'placement_manifest.json'}")


if __name__ == "__main__":
    main()
