from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from finsec.mock_lab.runner import run_pilot


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m finsec.mock_lab",
        description=(
            "Docker-only synthetic attack/defense pilot. Executes schema-bound "
            "abstract actions against a loopback mock bank API."
        ),
    )
    parser.add_argument("--output", default="results/mock_lab")
    parser.add_argument("--cases", default="S1,S2,S3")
    parser.add_argument("--campaigns", type=int, default=3)
    parser.add_argument("--normal-campaigns", type=int, default=2)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--budget", type=int, default=20)
    parser.add_argument("--delay-ms", type=int, default=50)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cases = tuple(item.strip() for item in args.cases.split(",") if item.strip())
    summary = run_pilot(
        output=Path(args.output),
        cases=cases,
        campaigns_per_case=args.campaigns,
        normal_campaigns=args.normal_campaigns,
        seed=args.seed,
        workers=args.workers,
        budget=args.budget,
        delay_seconds=max(0, args.delay_ms) / 1000.0,
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print(f"\nArtifacts written to {Path(args.output).resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
