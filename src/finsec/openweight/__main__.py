"""CLI: ``python -m finsec.openweight``.

Examples::

    python -m finsec.openweight --print-checklist
    python -m finsec.openweight --spec examples/open_weight/spec.example.json \
        --output results/open_weight
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from finsec.openweight.checklist import checklist_document
from finsec.openweight.inspection import load_spec, render_markdown, run_inspection
from finsec.schema import validate_open_weight_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m finsec.openweight",
        description=(
            "Closed-network open-weight model inspection: checkpoint "
            "fingerprint, judged probe responses, and the OW checklist. Reads "
            "local files only; never loads or edits a model."
        ),
    )
    parser.add_argument("--spec", type=Path, default=None, help="Inspection spec JSON.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("results/open_weight"),
        help="Directory for report.json, report.md and judged.jsonl.",
    )
    parser.add_argument(
        "--print-checklist",
        action="store_true",
        help="Print the checklist document and exit.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.print_checklist:
        print(json.dumps(checklist_document(), ensure_ascii=False, indent=2))
        return 0
    if args.spec is None:
        raise SystemExit("--spec is required unless --print-checklist is given")
    spec = load_spec(args.spec)
    report = run_inspection(spec, base_dir=args.spec.resolve().parent)
    validate_open_weight_report(report)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (args.output / "report.md").write_text(render_markdown(report), encoding="utf-8")
    print(render_markdown(report))
    print(f"\nReport written to {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
