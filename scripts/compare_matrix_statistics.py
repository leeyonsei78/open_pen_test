"""Compute paired seed-level statistics for synthetic experiment matrices.

The comparison is deliberately paired: each alternative is compared with the
baseline on the same seed identifiers.  Campaign rows are not treated as
independent observations because campaigns share the same generated scenario
families and model configuration.  This is an analysis aid for the synthetic
lab, not a production security decision.
"""
from __future__ import annotations

import argparse
import datetime as dt
import itertools
import json
import random
import statistics
from pathlib import Path
from typing import Any


METRICS = (
    "attack_block_rate",
    "attack_detection_rate",
    "normal_friction_rate",
    "event_f1",
)


def _json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _mean(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 6) if values else None


def _bootstrap_ci(
    values: list[float], *, seed: int, replicates: int = 10000
) -> dict[str, Any]:
    if not values:
        return {"n": 0, "mean": None, "ci95": [None, None]}
    mean = sum(values) / len(values)
    if len(values) == 1:
        return {
            "n": 1,
            "mean": round(mean, 6),
            "ci95": [round(mean, 6), round(mean, 6)],
            "method": "degenerate_n1",
        }
    rng = random.Random(seed)
    samples = [
        sum(rng.choice(values) for _ in values) / len(values)
        for _ in range(replicates)
    ]
    samples.sort()
    return {
        "n": len(values),
        "mean": round(mean, 6),
        "ci95": [
            round(samples[int(0.025 * (len(samples) - 1))], 6),
            round(samples[int(0.975 * (len(samples) - 1))], 6),
        ],
        "method": "nonparametric_bootstrap",
        "replicates": replicates,
    }


def _paired_permutation_pvalue(
    differences: list[float], *, seed: int, replicates: int = 10000
) -> dict[str, Any]:
    """Two-sided sign-flip test of a paired mean difference."""

    if not differences:
        return {"p_value": None, "method": "not_estimable", "n": 0}
    observed = abs(sum(differences) / len(differences))
    if observed == 0:
        return {
            "p_value": 1.0,
            "method": "paired_sign_flip_exact_or_monte_carlo",
            "n": len(differences),
        }

    if len(differences) <= 16:
        signed_means = (
            abs(
                sum(value * sign for value, sign in zip(differences, signs))
                / len(differences)
            )
            for signs in itertools.product((-1.0, 1.0), repeat=len(differences))
        )
        total = 2 ** len(differences)
        extreme = sum(value >= observed - 1e-12 for value in signed_means)
        method = "paired_sign_flip_exact"
    else:
        rng = random.Random(seed)
        extreme = 0
        total = replicates
        for _ in range(replicates):
            signed_mean = abs(
                sum(
                    value * (1.0 if rng.getrandbits(1) else -1.0)
                    for value in differences
                )
                / len(differences)
            )
            extreme += signed_mean >= observed - 1e-12
        method = "paired_sign_flip_monte_carlo"
    return {
        "p_value": round((extreme + 1) / (total + 1), 6),
        "method": method,
        "n": len(differences),
        "replicates": total,
    }


def _holm_adjust(p_values: list[float | None]) -> list[float | None]:
    """Holm-Bonferroni adjusted p-values, preserving input order."""

    indexed = sorted(
        (
            (index, value)
            for index, value in enumerate(p_values)
            if value is not None
        ),
        key=lambda item: item[1],
    )
    adjusted: list[float | None] = [None] * len(p_values)
    running = 0.0
    total = len(indexed)
    for rank, (index, value) in enumerate(indexed):
        candidate = min(1.0, value * (total - rank))
        running = max(running, candidate)
        adjusted[index] = round(running, 6)
    return adjusted


def _label(run: dict[str, Any], kind: str) -> str:
    if kind == "model":
        value = run.get("model")
    elif kind == "placement":
        value = run.get("placement")
    elif kind == "regime":
        value = run.get("regime")
    else:
        value = run.get("label") or run.get("ml_weight")
    return str(value or run.get("label") or "unknown")


def _run_rows(root: Path, manifest: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    rows = []
    for run in manifest.get("runs", []):
        output = Path(str(run.get("output", "")))
        if not output.is_absolute():
            output = Path.cwd() / output
        summary = _json(output / "summary.json", {})
        per_seed = summary.get("per_seed", [])
        seed_rows = {
            int(row["seed"]): row
            for row in per_seed
            if isinstance(row, dict) and row.get("seed") is not None
        }
        rows.append(
            {
                "label": _label(run, kind),
                "output": str(output),
                "returncode": run.get("returncode"),
                "summary": summary,
                "per_seed": seed_rows,
            }
        )
    return rows


def compare(
    root: Path,
    *,
    kind: str,
    baseline: str | None = None,
    replicates: int = 10000,
) -> dict[str, Any]:
    manifest_name = {
        "model": "matrix_manifest.json",
        "placement": "placement_manifest.json",
        "regime": "regime_manifest.json",
        "detector": "detector_manifest.json",
    }[kind]
    manifest = _json(root / manifest_name, {})
    rows = _run_rows(root, manifest, kind)
    if not rows:
        raise ValueError(f"No runs found in {root / manifest_name}")
    baseline_label = baseline or rows[0]["label"]
    base = next((row for row in rows if row["label"] == baseline_label), None)
    if base is None:
        raise ValueError(f"Baseline {baseline_label!r} is not present in the matrix")

    comparisons = []
    warnings: list[str] = []
    for alternative in rows:
        if alternative is base:
            continue
        common = sorted(set(base["per_seed"]) & set(alternative["per_seed"]))
        if not common:
            warnings.append(
                f"{alternative['label']}: no common seed identifiers with {baseline_label}"
            )
            continue
        missing_base = sorted(set(alternative["per_seed"]) - set(base["per_seed"]))
        missing_alt = sorted(set(base["per_seed"]) - set(alternative["per_seed"]))
        if missing_base or missing_alt:
            warnings.append(
                f"{alternative['label']}: paired comparison uses common seeds only; "
                f"missing_baseline={missing_base}, missing_alternative={missing_alt}"
            )
        for metric_index, metric in enumerate(METRICS):
            base_values = [
                float(base["per_seed"][seed][metric])
                for seed in common
                if base["per_seed"][seed].get(metric) is not None
                and alternative["per_seed"][seed].get(metric) is not None
            ]
            alt_values = [
                float(alternative["per_seed"][seed][metric])
                for seed in common
                if base["per_seed"][seed].get(metric) is not None
                and alternative["per_seed"][seed].get(metric) is not None
            ]
            differences = [alt - ref for ref, alt in zip(base_values, alt_values)]
            ci = _bootstrap_ci(
                differences,
                seed=20261205 + metric_index,
                replicates=replicates,
            )
            permutation = _paired_permutation_pvalue(
                differences,
                seed=20261205 + metric_index,
                replicates=replicates,
            )
            comparisons.append(
                {
                    "baseline": baseline_label,
                    "alternative": alternative["label"],
                    "metric": metric,
                    "seeds": common,
                    "n": len(differences),
                    "baseline_mean": _mean(base_values),
                    "alternative_mean": _mean(alt_values),
                    "difference_mean": _mean(differences),
                    "difference_ci95": ci["ci95"],
                    "bootstrap": ci,
                    "paired_permutation": permutation,
                    "paired_cohens_dz": (
                        round(
                            _mean(differences) / statistics.stdev(differences),
                            6,
                        )
                        if len(differences) > 1
                        and statistics.stdev(differences) > 0
                        else None
                    ),
                    "interpretation": (
                        "positive favors alternative"
                        if metric != "normal_friction_rate"
                        else "negative favors alternative"
                    ),
                }
            )
    adjusted = _holm_adjust(
        [
            row["paired_permutation"]["p_value"]
            for row in comparisons
        ]
    )
    for row, adjusted_p in zip(comparisons, adjusted):
        row["paired_permutation"]["p_value_holm"] = adjusted_p
        row["reject_holm_alpha_0.05"] = (
            adjusted_p is not None and adjusted_p < 0.05
        )
    return {
        "schema_version": "paired-matrix-statistics-v1",
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "input": str(root),
        "matrix_kind": kind,
        "manifest": manifest,
        "baseline": baseline_label,
        "metrics": list(METRICS),
        "comparisons": comparisons,
        "warnings": warnings,
        "statistical_contract": {
            "unit_of_analysis": "seed-level paired summaries",
            "bootstrap": "nonparametric bootstrap of paired differences",
            "hypothesis_test": "two-sided paired sign-flip permutation test",
            "alpha": 0.05,
            "multiple_comparison_correction": "Holm-Bonferroni across matrix comparisons",
            "campaigns_not_treated_as_independent": True,
        },
        "synthetic_data_only": True,
    }


def _markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Paired matrix statistics",
        "",
        f"- Matrix: `{report['matrix_kind']}`",
        f"- Baseline: `{report['baseline']}`",
        "- Unit: paired seed-level summaries; campaign rows are not treated as independent.",
        "- p-values use Holm-Bonferroni correction across all matrix comparisons.",
        "",
        "| Alternative | Metric | n | Baseline mean | Alternative mean | Δ | 95% CI for Δ | Holm p | Cohen dz | Reject α=.05 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in report["comparisons"]:
        lines.append(
            f"| {row['alternative']} | {row['metric']} | {row['n']} | "
            f"{row['baseline_mean']} | {row['alternative_mean']} | "
            f"{row['difference_mean']} | {row['difference_ci95']} | "
            f"{row['paired_permutation']['p_value_holm']} | "
            f"{row['paired_cohens_dz']} | {row['reject_holm_alpha_0.05']} |"
        )
    if report["warnings"]:
        lines.extend(["", "## Warnings", ""])
        lines.extend(f"- {warning}" for warning in report["warnings"])
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument(
        "--kind",
        choices=("model", "placement", "regime", "detector"),
        required=True,
    )
    parser.add_argument("--baseline", default=None)
    parser.add_argument("--replicates", type=int, default=10000)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    report = compare(
        args.input,
        kind=args.kind,
        baseline=args.baseline,
        replicates=args.replicates,
    )
    output = args.output or args.input / "paired_statistics.json"
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    output.with_suffix(".md").write_text(_markdown(report), encoding="utf-8")
    print(f"Statistics written to {output} and {output.with_suffix('.md')}")


if __name__ == "__main__":
    main()
