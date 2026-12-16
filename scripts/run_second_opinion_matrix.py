"""Prepare the 10-seed comparison of rules+ML vs the second-opinion gate.

The script only *stages* the runs: it builds the exact ``docker compose``
commands for the baseline (rules+ML, ``--llm-mode off``) and the treatment
(``--llm-placement second_opinion`` with a host-local Ollama model), records
them in a manifest, and leaves execution to the operator. ``--dry-run`` writes
the same manifest without invoking Docker, which is how the pipeline is tested
in CI without a model.

Only the loopback mock lab and a host-local Ollama endpoint are used. No real
target, credential, or external service is involved.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
from pathlib import Path
from typing import Any

CONDITIONS = ("baseline", "second_opinion")
DEFAULT_SEEDS = "1,2,3,4,5,6,7,8,9,10"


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


def build_command(
    *,
    condition: str,
    output: Path,
    args: argparse.Namespace,
) -> list[str]:
    """Return the container command for one condition."""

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
        "--normal-cases",
        args.normal_cases,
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
        "--attack-modes",
        args.attack_modes,
        "--time-regime",
        "baseline",
    ]
    if condition == "baseline":
        # Rules + ML only: the control condition from the pilot document.
        command += ["--llm-mode", "off"]
    elif condition == "second_opinion":
        command += [
            "--llm-mode",
            "ollama",
            "--llm-placement",
            "second_opinion",
            "--defender-llm-model",
            args.model,
            "--llm-timeout",
            str(args.llm_timeout),
            "--llm-gate-mode",
            args.gate_mode,
            "--llm-second-opinion-min-confidence",
            str(args.second_opinion_min_confidence),
            "--llm-second-opinion-min-risk",
            str(args.second_opinion_min_risk),
            "--llm-second-opinion-margin",
            str(args.second_opinion_margin),
            "--llm-second-opinion-max-escalation",
            str(args.second_opinion_max_escalation),
            "--llm-second-opinion-require-independent-signal",
            args.require_independent_signal,
        ]
    else:
        raise ValueError(f"Unknown condition: {condition}")
    return command


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Stage the 10-seed baseline vs second-opinion comparison. "
            "Execution uses docker compose and a host-local Ollama model."
        )
    )
    parser.add_argument("--conditions", default=",".join(CONDITIONS))
    parser.add_argument("--output-root", type=Path, default=Path("results/second_opinion_matrix"))
    parser.add_argument("--model", default="qwen2.5:14b")
    parser.add_argument("--cases", default="S1,S2,S3,S4,S5")
    parser.add_argument("--bypass-cases", default="S7_BYPASS")
    parser.add_argument(
        "--normal-cases",
        default="NORMAL_DEFAULT,NORMAL_NEW_DEVICE,NORMAL_TRAVEL,NORMAL_APPROVER",
    )
    parser.add_argument("--training-cases", default="S1,S2,S3")
    parser.add_argument("--campaigns", type=int, default=1)
    parser.add_argument("--normal-campaigns", type=int, default=1)
    parser.add_argument("--seeds", default=DEFAULT_SEEDS)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--budget", type=int, default=20)
    parser.add_argument("--delay-ms", type=int, default=20)
    parser.add_argument("--llm-timeout", type=float, default=180.0)
    parser.add_argument("--gate-mode", choices=("all", "boundary"), default="boundary")
    parser.add_argument("--second-opinion-min-confidence", type=float, default=0.65)
    parser.add_argument("--second-opinion-min-risk", type=float, default=0.05)
    parser.add_argument("--second-opinion-margin", type=float, default=0.10)
    parser.add_argument("--second-opinion-max-escalation", type=int, default=1)
    parser.add_argument(
        "--require-independent-signal",
        choices=("on", "off"),
        default="on",
        help="'off' is the ablation that drops the independent harm signal.",
    )
    parser.add_argument("--attack-modes", default="fixed")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Write the manifest and print commands without running Docker.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    conditions = [item.strip() for item in args.conditions.split(",") if item.strip()]
    for condition in conditions:
        if condition not in CONDITIONS:
            raise SystemExit(f"Unknown condition: {condition}")
    args.output_root = Path(args.output_root)
    args.output_root.mkdir(parents=True, exist_ok=True)
    if not args.output_root.resolve().is_relative_to(
        (Path.cwd() / "results").resolve()
    ):
        print(
            "warning: output root is outside ./results, which is the only host "
            "directory mounted into mock-ai-lab; the container run would fail."
        )
    manifest: dict[str, Any] = {
        "schema_version": "second-opinion-matrix-v1",
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "git_commit": _commit(),
        "dry_run": bool(args.dry_run),
        "protocol": {
            "comparison": "same seed, same scenarios, rules+ML vs second opinion",
            "cases": args.cases,
            "bypass_cases": args.bypass_cases,
            "normal_cases": args.normal_cases,
            "training_cases": args.training_cases,
            "seeds": args.seeds,
            "campaigns_per_case": args.campaigns,
            "normal_campaigns": args.normal_campaigns,
            "budget_per_campaign": args.budget,
            "attack_modes": args.attack_modes,
            "time_regime": "baseline",
            "min_seed_count": 10,
            "reporting": [
                "outcome-rubric-v1 tier rates",
                "per-seed bootstrap 95% CI",
                "paired per-seed differences",
                "gate call/applied/suppressed counts",
                "accepted/fallback/timeout and latency",
            ],
        },
        "conditions": conditions,
        "runs": [],
        "synthetic_data_only": True,
    }
    for condition in conditions:
        output = args.output_root / _slug(condition)
        output.mkdir(parents=True, exist_ok=True)
        command = build_command(condition=condition, output=output, args=args)
        started = dt.datetime.now(dt.timezone.utc)
        returncode: int | None = None
        if args.dry_run:
            print("DRY RUN:", " ".join(command))
        else:
            returncode = subprocess.run(command, check=False).returncode
        ended = dt.datetime.now(dt.timezone.utc)
        record = {
            "condition": condition,
            "placement": "second_opinion" if condition == "second_opinion" else "off",
            "output": str(output),
            "command": command,
            "started_at": started.isoformat(),
            "ended_at": ended.isoformat(),
            "returncode": returncode,
            "executed": not args.dry_run,
            "git_commit": manifest["git_commit"],
        }
        manifest["runs"].append(record)
        (output / "second_opinion_run.json").write_text(
            json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (args.output_root / "second_opinion_manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    print(
        "Manifest written to "
        f"{args.output_root / 'second_opinion_manifest.json'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
