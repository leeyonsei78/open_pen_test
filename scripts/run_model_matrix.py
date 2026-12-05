"""Run a reproducible local-Ollama defender model matrix in Docker.

The matrix keeps scenario, seed, attack mode, budget, gate policy, and
temperature fixed while changing only the configured defender model. It never
contacts an external target; docker-compose restricts the mock lab to its
loopback API and the configured local Ollama bridge.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
from pathlib import Path
from typing import Any


def _slug(model: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", model).strip("_") or "model"


def _git_commit() -> str | None:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        check=False,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip() or None


def _summary(path: Path) -> dict[str, Any] | None:
    summary_path = path / "summary.json"
    if not summary_path.exists():
        return None
    return json.loads(summary_path.read_text(encoding="utf-8"))


def run_one(
    *,
    model: str,
    output_root: Path,
    cases: str,
    bypass_cases: str,
    campaigns: int,
    normal_campaigns: int,
    seeds: str,
    workers: int,
    budget: int,
    delay_ms: int,
    llm_timeout: float,
    gate_mode: str,
    boundary_margin: float,
    training_cases: str,
    time_regime: str,
    placement: str,
    attack_modes: str,
) -> dict[str, Any]:
    output = output_root / _slug(model)
    output.mkdir(parents=True, exist_ok=True)
    container_output = output.as_posix()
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
        container_output,
        "--cases",
        cases,
        "--bypass-cases",
        bypass_cases,
        "--training-cases",
        training_cases,
        "--time-regime",
        time_regime,
        "--attack-modes",
        attack_modes,
        "--campaigns",
        str(campaigns),
        "--normal-campaigns",
        str(normal_campaigns),
        "--seeds",
        seeds,
        "--workers",
        str(workers),
        "--budget",
        str(budget),
        "--delay-ms",
        str(delay_ms),
        "--llm-mode",
        "ollama",
        "--llm-timeout",
        str(llm_timeout),
        "--llm-gate-mode",
        gate_mode,
        "--llm-boundary-margin",
        str(boundary_margin),
        "--llm-placement",
        placement,
        "--defender-llm-model",
        model,
    ]
    code_commit = _git_commit()
    started = dt.datetime.now(dt.timezone.utc)
    completed = subprocess.run(command, check=False)
    ended = dt.datetime.now(dt.timezone.utc)
    result = {
        "model": model,
        "output": str(output),
        "command": command,
        "started_at": started.isoformat(),
        "ended_at": ended.isoformat(),
        "returncode": completed.returncode,
        "git_commit": code_commit,
        "summary": _summary(output),
    }
    (output / "matrix_run.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--models",
        default="qwen2.5:14b,deepseek-r1:8b,llama3.1:8b",
        help="Comma-separated local Ollama defender model tags.",
    )
    parser.add_argument(
        "--output-root",
        type=Path,
        default=Path("results/model_matrix_boundary"),
    )
    parser.add_argument("--cases", default="S1,S2,S3")
    parser.add_argument("--bypass-cases", default="S7_BYPASS")
    parser.add_argument("--campaigns", type=int, default=1)
    parser.add_argument("--normal-campaigns", type=int, default=1)
    parser.add_argument("--seeds", default="1")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--budget", type=int, default=20)
    parser.add_argument("--delay-ms", type=int, default=20)
    parser.add_argument("--llm-timeout", type=float, default=180.0)
    parser.add_argument("--gate-mode", choices=("all", "boundary"), default="boundary")
    parser.add_argument("--boundary-margin", type=float, default=0.10)
    parser.add_argument("--training-cases", default="S1,S2,S3")
    parser.add_argument(
        "--time-regime", choices=("baseline", "drifted"), default="baseline"
    )
    parser.add_argument(
        "--placement",
        choices=("inline", "gated_advisor", "async_soc"),
        default="gated_advisor",
    )
    parser.add_argument(
        "--attack-modes",
        default="fixed,adaptive,fuzzer",
        help="Comma-separated synthetic attack modes.",
    )
    args = parser.parse_args()

    args.output_root.mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema_version": "model-matrix-v1",
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "git_commit": _git_commit(),
        "fixed_conditions": {
            "cases": args.cases,
            "bypass_cases": args.bypass_cases,
            "campaigns": args.campaigns,
            "normal_campaigns": args.normal_campaigns,
            "seeds": args.seeds,
            "workers": args.workers,
            "budget": args.budget,
            "delay_ms": args.delay_ms,
            "llm_timeout": args.llm_timeout,
            "gate_mode": args.gate_mode,
            "boundary_margin": args.boundary_margin,
            "training_cases": args.training_cases,
            "time_regime": args.time_regime,
            "placement": args.placement,
            "attack_modes": args.attack_modes,
        },
        "models": [model.strip() for model in args.models.split(",") if model.strip()],
        "runs": [],
        "synthetic_data_only": True,
    }
    for model in manifest["models"]:
        print(f"=== defender model: {model} ===", flush=True)
        manifest["runs"].append(
            run_one(
                model=model,
                output_root=args.output_root,
                cases=args.cases,
                bypass_cases=args.bypass_cases,
                campaigns=args.campaigns,
                normal_campaigns=args.normal_campaigns,
                seeds=args.seeds,
                workers=args.workers,
                budget=args.budget,
                delay_ms=args.delay_ms,
                llm_timeout=args.llm_timeout,
                gate_mode=args.gate_mode,
                boundary_margin=args.boundary_margin,
                training_cases=args.training_cases,
                time_regime=args.time_regime,
                placement=args.placement,
                attack_modes=args.attack_modes,
            )
        )
        (args.output_root / "matrix_manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    print(
        f"Matrix manifest written to "
        f"{args.output_root / 'matrix_manifest.json'}"
    )


if __name__ == "__main__":
    main()
