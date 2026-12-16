"""Tests for the 10-seed second-opinion staging and comparison scripts.

Docker and Ollama are never invoked here: the staging script is exercised with
``--dry-run`` and the comparison script is fed small synthetic summaries.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, relative: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


run_matrix = _load("run_second_opinion_matrix", "scripts/run_second_opinion_matrix.py")
compare_matrix = _load(
    "compare_second_opinion_matrix", "scripts/compare_second_opinion_matrix.py"
)


def _per_seed(seeds: list[int], **values: float) -> list[dict[str, float]]:
    return [{"seed": seed, **values} for seed in seeds]


def _write_summary(
    path: Path,
    *,
    block: float,
    friction: float,
    fpr: float,
    fnr: float,
    tiers: dict[str, float],
    per_seed: list[dict[str, float]],
    gate: dict[str, float] | None = None,
) -> None:
    path.mkdir(parents=True, exist_ok=True)
    summary = {
        "campaigns_total": 2 * len(per_seed),
        "attack_campaigns": len(per_seed),
        "normal_campaigns": len(per_seed),
        "campaign_errors": 0,
        "attack_block_rate": block,
        "attack_detection_rate": block,
        "attack_success_rate": round(1 - block, 6),
        "normal_friction_rate": friction,
        "event_f1": 0.5,
        "event_pr_auc": 0.5,
        "event_mcc": 0.2,
        "event_fpr": fpr,
        "event_fnr": fnr,
        "alert_rate": 0.1,
        "risk_calibration": {"brier_score": 0.1},
        "outcome_tiers": tiers,
        "per_seed": per_seed,
        "second_opinion": gate or {},
    }
    (path / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False), encoding="utf-8"
    )


def test_dry_run_stages_both_conditions(tmp_path: Path) -> None:
    root = tmp_path / "matrix"
    code = run_matrix.main(
        ["--dry-run", "--output-root", str(root), "--seeds", "1,2"]
    )
    assert code == 0
    manifest = json.loads(
        (root / "second_opinion_manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["schema_version"] == "second-opinion-matrix-v1"
    assert manifest["dry_run"] is True
    assert manifest["conditions"] == ["baseline", "second_opinion"]
    assert manifest["protocol"]["min_seed_count"] == 10
    assert manifest["protocol"]["seeds"] == "1,2"
    runs = {run["condition"]: run for run in manifest["runs"]}
    baseline = runs["baseline"]["command"]
    treatment = runs["second_opinion"]["command"]
    assert baseline[baseline.index("--llm-mode") + 1] == "off"
    assert treatment[treatment.index("--llm-mode") + 1] == "ollama"
    assert (
        treatment[treatment.index("--llm-placement") + 1] == "second_opinion"
    )
    assert (
        treatment[treatment.index("--llm-second-opinion-require-independent-signal") + 1]
        == "on"
    )
    assert "--llm-second-opinion-min-confidence" in treatment
    assert runs["second_opinion"]["executed"] is False
    assert (root / "second_opinion" / "second_opinion_run.json").exists()
    assert "S7_BYPASS" in treatment[treatment.index("--bypass-cases") + 1]
    assert "NORMAL_TRAVEL" in treatment[treatment.index("--normal-cases") + 1]


def _manifest(root: Path, seeds: list[int]) -> None:
    runs = []
    for condition in ("baseline", "second_opinion"):
        runs.append(
            {
                "condition": condition,
                "placement": "off" if condition == "baseline" else "second_opinion",
                "output": str(root / condition),
                "command": ["docker"],
                "returncode": 0,
                "executed": True,
            }
        )
    (root).mkdir(parents=True, exist_ok=True)
    (root / "second_opinion_manifest.json").write_text(
        json.dumps({"schema_version": "second-opinion-matrix-v1", "runs": runs}),
        encoding="utf-8",
    )


def _tiers(actionable: float = 0.0, decoy: float = 0.0) -> dict[str, float]:
    return {
        "actionable_exploit_rate": actionable,
        "decoy_rate": decoy,
        "bypass_only_rate": 0.0,
        "blocked_rate": 1.0 - actionable - decoy,
    }


def test_comparison_supports_improvement_under_friction_constraint(
    tmp_path: Path,
) -> None:
    seeds = [1, 2, 3]
    _manifest(tmp_path, seeds)
    _write_summary(
        tmp_path / "baseline",
        block=0.67,
        friction=0.0,
        fpr=0.0,
        fnr=0.33,
        tiers=_tiers(),
        per_seed=_per_seed(seeds, attack_block_rate=0.67, normal_friction_rate=0.0),
    )
    _write_summary(
        tmp_path / "second_opinion",
        block=1.0,
        friction=0.0,
        fpr=0.0,
        fnr=0.0,
        tiers=_tiers(),
        per_seed=_per_seed(seeds, attack_block_rate=1.0, normal_friction_rate=0.0),
        gate={"eligible": 9, "applied": 3, "call_rate_per_event": 0.2},
    )
    report = compare_matrix.summarize(tmp_path)
    assert report["verdict"]["status"] == "supported"
    assert report["verdict"]["constraint"]["normal_friction_not_worse"] is True
    paired = report["paired"]["metrics"]["attack_block_rate"]
    assert paired["n"] == 3
    assert paired["ci95"][0] > 0
    assert "Verdict" in compare_matrix.markdown(report)


def test_comparison_reports_constraint_violation(tmp_path: Path) -> None:
    seeds = [1, 2]
    _manifest(tmp_path, seeds)
    _write_summary(
        tmp_path / "baseline",
        block=0.5,
        friction=0.0,
        fpr=0.0,
        fnr=0.5,
        tiers=_tiers(),
        per_seed=_per_seed(seeds, attack_block_rate=0.5, normal_friction_rate=0.0),
    )
    _write_summary(
        tmp_path / "second_opinion",
        block=1.0,
        friction=0.5,
        fpr=0.2,
        fnr=0.0,
        tiers=_tiers(actionable=0.0),
        per_seed=_per_seed(seeds, attack_block_rate=1.0, normal_friction_rate=0.5),
        gate={"eligible": 4, "applied": 2},
    )
    report = compare_matrix.summarize(tmp_path)
    assert report["verdict"]["status"] == "constraint_violated"
    assert (
        report["verdict"]["constraint"]["treatment_event_fpr_within_preregistered"]
        is False
    )


def test_comparison_reports_not_run_for_staged_only_manifest(tmp_path: Path) -> None:
    _manifest(tmp_path, [1])
    report = compare_matrix.summarize(tmp_path)
    assert report["verdict"]["status"] == "not_run"
    assert report["paired"] is None


def test_comparison_reports_no_effect_when_gate_never_applies(tmp_path: Path) -> None:
    seeds = [1, 2]
    _manifest(tmp_path, seeds)
    for condition, block in (("baseline", 0.5), ("second_opinion", 0.5)):
        _write_summary(
            tmp_path / condition,
            block=block,
            friction=0.0,
            fpr=0.0,
            fnr=0.5,
            tiers=_tiers(),
            per_seed=_per_seed(seeds, attack_block_rate=block, normal_friction_rate=0.0),
            gate={"eligible": 6, "applied": 0},
        )
    report = compare_matrix.summarize(tmp_path)
    assert report["verdict"]["status"] == "no_effect_possible"


def test_comparison_not_supported_without_paired_gain(tmp_path: Path) -> None:
    seeds = [1, 2]
    _manifest(tmp_path, seeds)
    for condition, block in (("baseline", 0.8), ("second_opinion", 0.8)):
        _write_summary(
            tmp_path / condition,
            block=block,
            friction=0.0,
            fpr=0.0,
            fnr=0.2,
            tiers=_tiers(),
            per_seed=_per_seed(seeds, attack_block_rate=block, normal_friction_rate=0.0),
            gate={"eligible": 5, "applied": 1},
        )
    report = compare_matrix.summarize(tmp_path)
    assert report["verdict"]["status"] == "not_supported"
