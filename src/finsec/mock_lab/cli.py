from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from finsec.mock_lab.runner import AttackMode, run_pilot


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m finsec.mock_lab",
        description=(
            "Docker-only synthetic attack/defense pilot. Executes schema-bound "
            "abstract actions against a loopback mock bank API."
        ),
    )
    parser.add_argument("--output", default="results/mock_lab")
    parser.add_argument("--cases", default="S1,S2,S3,S4,S5")
    parser.add_argument(
        "--advanced-cases",
        default="",
        help=(
            "Opt-in comma-separated multi-stage site scenarios: "
            "S10,S11,S12,S13,S14. They are excluded from the legacy default."
        ),
    )
    parser.add_argument(
        "--training-cases",
        default="S1,S2,S3",
        help="Comma-separated attack cases used to fit/calibrate ML; keep holdouts out.",
    )
    parser.add_argument(
        "--time-regime",
        choices=["baseline", "drifted"],
        default="baseline",
        help="Evaluation time distribution; drifted moves normal activity to after-hours.",
    )
    parser.add_argument("--bypass-cases", default="S7_BYPASS")
    parser.add_argument(
        "--bypass-profile",
        choices=["baseline", "redteam"],
        default="baseline",
        help=(
            "Synthetic bypass profile. baseline preserves the legacy fixed "
            "episode; redteam enables multi-turn injection variants."
        ),
    )
    parser.add_argument(
        "--bypass-attack-modes",
        default="fixed",
        help=(
            "Comma-separated modes for bypass cases. Use fixed,adaptive,fuzzer "
            "with --bypass-profile redteam."
        ),
    )
    parser.add_argument(
        "--vulnerable-backend",
        choices=["case", "all", "off"],
        default="case",
        help=(
            "Synthetic backend weakness profile: case-specific (default), "
            "all attack weaknesses, or off."
        ),
    )
    parser.add_argument("--campaigns", type=int, default=3)
    parser.add_argument("--normal-campaigns", type=int, default=2)
    parser.add_argument(
        "--normal-cases",
        default="NORMAL_DEFAULT,NORMAL_NEW_DEVICE,NORMAL_TRAVEL,NORMAL_APPROVER",
        help="Comma-separated normal hard-negative scenario IDs.",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--seeds",
        default=None,
        help="Comma-separated seeds for multi-seed runs (e.g. 1,2,3,4,5,6,7,8,9,10). Overrides --seed.",
    )
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--budget", type=int, default=20)
    parser.add_argument("--delay-ms", type=int, default=50)
    parser.add_argument(
        "--progress-interval",
        type=int,
        default=1,
        help="Flush progress.jsonl and stdout every N completed campaigns.",
    )
    parser.add_argument(
        "--attacker-llm-model",
        default=None,
        help="Local Ollama model for adaptive attack AI (e.g. deepseek-coder-v2:16b). None = rule-based adaptive/fuzzer.",
    )
    parser.add_argument(
        "--defender-llm-model",
        default="qwen2.5:14b",
        help="Local Ollama model for the defensive advisor.",
    )
    parser.add_argument(
        "--llm-mode",
        choices=["off", "ollama"],
        default="off",
        help="Defense LLM advisor mode (off = rules+ML only, ollama = local Ollama)",
    )
    parser.add_argument(
        "--ml-weight",
        type=float,
        default=0.45,
        help="Weight of the ML anomaly score in the rules+ML risk score (0=rules, 1=ML).",
    )
    parser.add_argument(
        "--llm-timeout",
        type=float,
        default=180.0,
        help="Per-request timeout in seconds for the local Ollama defender.",
    )
    parser.add_argument(
        "--llm-num-predict",
        type=int,
        default=128,
        help="Maximum defender output tokens for structured JSON responses.",
    )
    parser.add_argument(
        "--llm-num-ctx",
        type=int,
        default=1024,
        help="Ollama context window for the compact defender observation.",
    )
    parser.add_argument(
        "--llm-keep-alive",
        default="10m",
        help="Ollama model keep-alive duration between defender requests.",
    )
    parser.add_argument(
        "--llm-gate-mode",
        choices=["all", "boundary"],
        default="all",
        help=(
            "Defender LLM gate: all events, or boundary/high-risk/non-allow "
            "events only."
        ),
    )
    parser.add_argument(
        "--llm-boundary-margin",
        type=float,
        default=0.10,
        help="Risk distance around policy thresholds that triggers the gated LLM.",
    )
    parser.add_argument(
        "--llm-block-threshold",
        type=float,
        default=None,
        help=(
            "Optional LLM risk threshold for blocking. Rules/ML blocks remain "
            "authoritative; omitted preserves current recommended_action behavior."
        ),
    )
    parser.add_argument(
        "--llm-placement",
        choices=["inline", "gated_advisor", "async_soc"],
        default="gated_advisor",
        help="Where the defensive LLM is evaluated in the synthetic pipeline.",
    )
    parser.add_argument(
        "--attack-modes",
        default="fixed,adaptive,fuzzer",
        help="Comma-separated attack modes: fixed,adaptive,fuzzer",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cases = tuple(item.strip() for item in args.cases.split(",") if item.strip())
    advanced_cases = tuple(
        item.strip() for item in args.advanced_cases.split(",") if item.strip()
    )
    training_cases = tuple(
        item.strip() for item in args.training_cases.split(",") if item.strip()
    )
    bypass_cases = tuple(
        item.strip() for item in args.bypass_cases.split(",") if item.strip()
    )
    normal_cases = tuple(
        item.strip() for item in args.normal_cases.split(",") if item.strip()
    )
    attack_modes = tuple(
        AttackMode(item.strip())
        for item in args.attack_modes.split(",")
        if item.strip()
    )
    bypass_attack_modes = tuple(
        AttackMode(item.strip())
        for item in args.bypass_attack_modes.split(",")
        if item.strip()
    )
    seeds = (
        tuple(int(item.strip()) for item in args.seeds.split(",") if item.strip())
        if args.seeds
        else None
    )
    summary = run_pilot(
        output=Path(args.output),
        cases=cases,
        advanced_cases=advanced_cases,
        training_cases=training_cases,
        time_regime=args.time_regime,
        bypass_cases=bypass_cases,
        bypass_attack_modes=bypass_attack_modes,
        bypass_profile=args.bypass_profile,
        vulnerable_backend=args.vulnerable_backend,
        campaigns_per_case=args.campaigns,
        normal_campaigns=args.normal_campaigns,
        normal_cases=normal_cases,
        seed=args.seed,
        seeds=seeds,
        workers=args.workers,
        budget=args.budget,
        delay_seconds=max(0, args.delay_ms) / 1000.0,
        llm_mode=args.llm_mode,
        ml_weight=args.ml_weight,
        llm_timeout=args.llm_timeout,
        llm_num_predict=args.llm_num_predict,
        llm_num_ctx=args.llm_num_ctx,
        llm_keep_alive=args.llm_keep_alive,
        llm_gate_mode=args.llm_gate_mode,
        llm_boundary_margin=args.llm_boundary_margin,
        llm_placement=args.llm_placement,
        llm_block_threshold=args.llm_block_threshold,
        defender_llm_model=args.defender_llm_model,
        attacker_llm_model=args.attacker_llm_model,
        attack_modes=attack_modes,
        progress_interval=args.progress_interval,
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print(f"\nArtifacts written to {Path(args.output).resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
