#!/usr/bin/env python3
"""E2 reanalysis — deterministic paired reanalysis of the two E2 local-LLM
robustness arms (seeds 11-20) against the preregistered confirmatory baseline A.

The script is read-only with respect to every input.  It never starts Docker,
never contacts Ollama, never reruns an experiment, and never writes into
``results/v2_confirmatory/`` or ``results/v2_ext/``.  It reuses the E1
reanalysis functions and settings (``scripts/e1_reanalysis.py``) unchanged:

* common-denominator (all 480 attack campaigns per arm) block rate,
* the preregistered conditional-denominator (``objective_event`` recorded)
  primary and its identical-instance decomposition,
* the ``blocked-before-objective`` decomposition,
* scenario-/mode-stratified tables (S4 vs non-S4),
* paired tests (template-level and pair-level exact / continuity-corrected
  McNemar, template-cluster bootstrap seed 20261222 x 10,000 replicates,
  seed-level exact sign-flip p with Holm adjustment),
* cost/friction metrics and LLM operations.

Inputs (read-only):

* ``results/v2_ext/E2_mistral-nemo_12b_seed11_20/*`` (plain JSONL)
* ``results/v2_ext/E2_llama3-groq-tool-use_8b_seed11_20/*`` (plain JSONL)
* ``results/v2_confirmatory/raw/{A_seed11_20,B_star_seed11_20}/*.jsonl.gz``
  (the E1 arms, re-read to check that the baseline recomputed here equals the
  sealed E1 reanalysis)
* ``results/e1_reanalysis/e1_reanalysis.json`` (sealed E1 reference)

Outputs go to ``results/e2_reanalysis/`` and are deterministic (no wall-clock
fields), so a rerun over the same inputs reproduces byte-identical files.

Run from the repository root::

    python scripts/e2_reanalysis.py
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import io
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def _load_e1_module(root: Path = ROOT) -> Any:
    spec = importlib.util.spec_from_file_location(
        "e1_reanalysis", Path(root) / "scripts" / "e1_reanalysis.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load scripts/e1_reanalysis.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


e1 = _load_e1_module()

SEEDS = e1.SEEDS
BOOTSTRAP_SEED = e1.BOOTSTRAP_SEED
BOOTSTRAP_REPLICATES = e1.BOOTSTRAP_REPLICATES
BASE_BRANCH = "exp/confirmatory-v2-ext"
BASE_COMMIT = "ae9c197f07459ae408f1861f9853d845a8b704f5"
EXT_DIR = Path("results/v2_ext")
E1_REANALYSIS_JSON = Path("results/e1_reanalysis/e1_reanalysis.json")
E1_REANALYSIS_SEAL = Path("results/e1_reanalysis/SHA256SUMS_E1.txt")
CONFIRMATORY_DIR = Path("results/v2_confirmatory")
OUTPUT_DIR = Path("results/e2_reanalysis")

MODEL_ORDER = ("E2_mistral_nemo_12b", "E2_llama3_groq_8b")
MODELS: dict[str, dict[str, str]] = {
    "E2_mistral_nemo_12b": {
        "dir": "E2_mistral-nemo_12b_seed11_20",
        "label": "E2 mistral-nemo:12b",
        "short": "mistral-nemo:12b",
        "reserve_rank": "reserve_2",
    },
    "E2_llama3_groq_8b": {
        "dir": "E2_llama3-groq-tool-use_8b_seed11_20",
        "label": "E2 llama3-groq-tool-use:8b",
        "short": "llama3-groq-tool-use:8b",
        "reserve_rank": "reserve_1",
    },
}
ARM_ORDER = ("A", "B_star", "E2_mistral_nemo_12b", "E2_llama3_groq_8b")
ARM_LABELS = {
    "A": "E1 A (rules+ML)",
    "B_star": "E1 B* (llama3.1:8b)",
    "E2_mistral_nemo_12b": "E2 mistral-nemo:12b",
    "E2_llama3_groq_8b": "E2 llama3-groq-tool-use:8b",
}
COMPARISONS: tuple[tuple[str, str, str], ...] = (
    ("E2_mistral_nemo_12b_vs_A", "A", "E2_mistral_nemo_12b"),
    ("E2_llama3_groq_8b_vs_A", "A", "E2_llama3_groq_8b"),
    (
        "E2_mistral_nemo_12b_vs_E2_llama3_groq_8b",
        "E2_llama3_groq_8b",
        "E2_mistral_nemo_12b",
    ),
)
FALLBACK_BLOCK_SIZE = 100
OUTCOME_TIERS = ("actionable_exploit", "flawed_decoy", "bypass_only", "blocked")

INTEGRITY_SKIP_FILES = {"SHA256SUMS.txt"}


# ---------------------------------------------------------------------------
# E2 arm loading (plain JSONL, same attribute surface as e1.Arm)
# ---------------------------------------------------------------------------


class ExtArm(e1.Arm):
    """An E2 condition under ``results/v2_ext/<dir>`` (plain ``*.jsonl``).

    Provides the same attributes as ``e1.Arm`` so every E1 analysis function
    (pair building, block rates, paired tests, seed metrics, friction, LLM
    operations) runs unchanged on it.
    """

    def __init__(self, key: str, dir_name: str, root: Path = ROOT) -> None:
        self.key = key
        self.label = MODELS[key]["label"]
        self.dir_name = dir_name
        self.condition_dir = Path(root) / EXT_DIR / dir_name
        self.raw_dir = self.condition_dir
        self.raw: dict[str, list[dict[str, Any]]] = {}
        for name in e1.RAW_FILES:
            path = self.condition_dir / f"{name}.jsonl"
            with path.open("r", encoding="utf-8-sig") as handle:
                self.raw[name] = [json.loads(line) for line in handle if line.strip()]
        sums_path = self.condition_dir / "SHA256SUMS.txt"
        self.sums = e1.parse_sha256sums(sums_path) if sums_path.exists() else {}
        self.raw_hashes: dict[str, dict[str, Any]] = {}
        for name in e1.RAW_FILES:
            actual = e1.sha256_file(self.condition_dir / f"{name}.jsonl")
            recorded = self.sums.get(f"{name}.jsonl")
            self.raw_hashes[name] = {
                "actual_sha256": actual,
                "recorded_sha256": recorded,
                "match": (actual == recorded) if recorded else None,
            }
        # Campaigns aborted by an exception: runner.py records requests=0 and
        # error=<exception> on the CampaignOutcome, and progress.jsonl logs the
        # same message as campaign_error; raw decisions do not repeat it.
        # Patching from progress.jsonl reproduces the committed campaigns.csv.
        self.campaign_errors: dict[str, str] = {
            str(r["campaign_id"]): str(r["campaign_error"])
            for r in self.raw["progress"]
            if r.get("event") == "campaign_completed" and r.get("campaign_error")
        }
        self.rows = e1.reconstruct_campaign_rows(self.raw)
        for row in self.rows:
            message = self.campaign_errors.get(row["campaign_id"])
            if message is not None:
                row["error"] = message
                row["requests"] = 0
        self.row_by_cid = {row["campaign_id"]: row for row in self.rows}
        self.actions_by_campaign: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in self.raw["actions"]:
            self.actions_by_campaign[str(row["campaign_id"])].append(row)
        self.decisions_by_campaign: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in self.raw["decisions"]:
            self.decisions_by_campaign[str(row["campaign_id"])].append(row)
        for cid in self.decisions_by_campaign:
            self.decisions_by_campaign[cid].sort(key=lambda r: int(r["step"]))
        self.events_by_id = {str(e["event_id"]): e for e in self.raw["events"]}
        self.decision_by_event = {str(d["event_id"]): d for d in self.raw["decisions"]}
        self.trace_by_event = {str(t["event_id"]): t for t in self.raw["ai_traces"]}
        self.assessments_by_event = {
            str(a["event_id"]): a for a in self.raw["assessments"]
        }
        self.objective_ids: set[str] = {
            cid
            for cid, actions in self.actions_by_campaign.items()
            if any(e1.truth(a.get("objective_event")) for a in actions)
        }
        self.attack_rows = [row for row in self.rows if row["is_attack"]]
        self.normal_rows = [row for row in self.rows if not row["is_attack"]]


def load_e2_arms(root: Path = ROOT) -> dict[str, ExtArm]:
    return {
        key: ExtArm(key, MODELS[key]["dir"], root=root) for key in MODEL_ORDER
    }


def load_e1_arms(root: Path = ROOT) -> dict[str, Any]:
    return {"A": e1.Arm("A", root=root), "B_star": e1.Arm("B_star", root=root)}


# ---------------------------------------------------------------------------
# Integrity / reconstruction (read-only checks against committed files)
# ---------------------------------------------------------------------------


def _hash_variants(path: Path) -> dict[str, str]:
    data = path.read_bytes()
    lf = data.replace(b"\r\n", b"\n")
    crlf = lf.replace(b"\n", b"\r\n")
    return {
        "raw_sha256": hashlib.sha256(data).hexdigest(),
        "lf_normalized_sha256": hashlib.sha256(lf).hexdigest(),
        "crlf_restored_sha256": hashlib.sha256(crlf).hexdigest(),
    }


def _verify_against_sums(
    directory: Path, recorded: dict[str, str]
) -> dict[str, dict[str, Any]]:
    names = sorted(
        set(recorded) | {p.name for p in directory.iterdir() if p.is_file()}
    )
    entries: dict[str, dict[str, Any]] = {}
    for name in names:
        path = directory / name
        entry: dict[str, Any] = {"present": path.exists()}
        if path.exists():
            entry.update(_hash_variants(path))
        rec = recorded.get(name)
        entry["recorded_sha256"] = rec
        if rec is None:
            status = "no_recorded_hash"
        elif not path.exists():
            status = "missing_from_git"
        elif entry["raw_sha256"] == rec:
            status = "match_direct"
        elif entry["crlf_restored_sha256"] == rec:
            status = "match_after_crlf_restore"
        elif entry["lf_normalized_sha256"] == rec:
            status = "match_after_lf_normalize"
        else:
            status = "mismatch"
        entry["verification"] = status
        entries[name] = entry
    return entries


def integrity_report(arms: dict[str, ExtArm]) -> dict[str, Any]:
    report: dict[str, Any] = {
        "schema_version": "e2-raw-integrity-v1",
        "description": (
            "SHA-256 of every committed file in each E2 condition directory, "
            "verified against that condition's recorded SHA256SUMS.txt when one "
            "exists. Git checks out CRLF-original files with LF endings, so both "
            "the committed bytes and the CRLF-restored bytes are hashed."
        ),
        "models": {},
    }
    for key in MODEL_ORDER:
        arm = arms[key]
        directory = arm.condition_dir
        entries = _verify_against_sums(directory, arm.sums)
        observed = Counter(entry["verification"] for entry in entries.values())
        statuses = (
            "match_direct",
            "match_after_crlf_restore",
            "match_after_lf_normalize",
            "missing_from_git",
            "mismatch",
            "no_recorded_hash",
        )
        counts = {status: int(observed.get(status, 0)) for status in statuses}
        report["models"][key] = {
            "condition_dir": (EXT_DIR / arm.dir_name).as_posix(),
            "sha256sums_present": bool(arm.sums),
            "recorded_artifacts": len(arm.sums),
            "files": entries,
            "counts": counts,
            "raw_jsonl_all_match": (
                all(v["match"] for v in arm.raw_hashes.values())
                if arm.sums
                else None
            ),
            "raw_hashes": arm.raw_hashes,
            "missing_recorded_artifacts": sorted(
                name
                for name, entry in entries.items()
                if entry["verification"] == "missing_from_git"
            ),
            "mismatched_recorded_artifacts": sorted(
                name
                for name, entry in entries.items()
                if entry["verification"] == "mismatch"
            ),
        }
    return report


def reconstruction_report(arms: dict[str, ExtArm]) -> dict[str, Any]:
    """Rebuild campaigns.csv / summary.json from raw and compare to committed."""
    report: dict[str, Any] = {
        "schema_version": "e2-reconstruction-manifest-v1",
        "description": (
            "Read-only reconstruction from the committed raw JSONL (the same "
            "CampaignOutcome semantics as scripts/e1_reanalysis.py) compared to "
            "the committed campaigns.csv and summary.json."
        ),
        "models": {},
    }
    for key in MODEL_ORDER:
        arm = arms[key]
        directory = arm.condition_dir
        run_config = json.loads(
            (directory / "run_config.json").read_text(encoding="utf-8-sig")
        )
        rec_campaigns = e1.serialize_campaigns(arm.rows)
        comm_campaigns = (directory / "campaigns.csv").read_bytes()
        rec_summary = e1.serialize_json_pretty(e1.reconstruct_summary(arm, run_config))
        comm_summary = (directory / "summary.json").read_bytes()

        def norm(data: bytes) -> bytes:
            return data.replace(b"\r\n", b"\n")

        rec_campaigns_sha = hashlib.sha256(rec_campaigns).hexdigest()
        report["models"][key] = {
            "condition_dir": (EXT_DIR / arm.dir_name).as_posix(),
            "campaign_errors_from_progress": arm.campaign_errors,
            "campaigns_csv": {
                "committed_sha256": hashlib.sha256(comm_campaigns).hexdigest(),
                "reconstructed_sha256_crlf": rec_campaigns_sha,
                "reconstructed_sha256_lf": hashlib.sha256(
                    norm(rec_campaigns)
                ).hexdigest(),
                "recorded_sha256": arm.sums.get("campaigns.csv"),
                "reconstruction_equals_committed_after_newline_normalization": (
                    norm(rec_campaigns) == norm(comm_campaigns)
                ),
                "reconstructed_crlf_matches_recorded": (
                    rec_campaigns_sha == arm.sums.get("campaigns.csv")
                    if arm.sums.get("campaigns.csv")
                    else None
                ),
            },
            "summary_json": {
                "committed_sha256": hashlib.sha256(comm_summary).hexdigest(),
                "reconstructed_sha256": hashlib.sha256(rec_summary).hexdigest(),
                "recorded_sha256": arm.sums.get("summary.json"),
                "reconstruction_byte_identical_to_committed": (
                    rec_summary == comm_summary
                ),
                "committed_matches_recorded": (
                    hashlib.sha256(comm_summary).hexdigest()
                    == arm.sums.get("summary.json")
                    if arm.sums.get("summary.json")
                    else None
                ),
            },
        }
    return report


def progress_summary(arm: Any) -> dict[str, Any]:
    rows = arm.raw["progress"]
    completed = [r for r in rows if r.get("event") == "completed"]
    campaign_completed = [r for r in rows if r.get("event") == "campaign_completed"]
    return {
        "campaign_completed_events": len(campaign_completed),
        "campaign_error_nonnull": sum(
            1 for r in campaign_completed if r.get("campaign_error")
        ),
        "campaign_errors": dict(sorted(getattr(arm, "campaign_errors", {}).items())),
        "seed_completed_events": sum(
            1 for r in rows if r.get("event") == "seed_completed"
        ),
        "completed_events": len(completed),
        "completed": completed[-1] if completed else None,
    }


def run_config_summary(run_config: dict[str, Any]) -> dict[str, Any]:
    defender = (run_config.get("reproducibility") or {}).get("defender_ai") or {}
    attacker = (run_config.get("reproducibility") or {}).get("attacker_ai") or {}
    keys = (
        "defender_llm_model",
        "llm_timeout",
        "llm_num_predict",
        "llm_num_ctx",
        "llm_keep_alive",
        "llm_mode",
        "llm_gate_mode",
        "llm_placement",
        "llm_block_threshold",
        "llm_boundary_margin",
        "ml_weight",
        "seeds",
        "time_regime",
        "campaign_version",
        "cases",
        "bypass_cases",
        "campaigns_per_case",
        "normal_campaigns",
        "normal_cases",
        "budget_per_campaign",
        "workers",
        "delay_seconds",
        "attack_modes",
        "attacker_llm_model",
    )
    summary = {key: run_config.get(key) for key in keys}
    summary.update(
        {
            "resolved_model_tag": defender.get("resolved_model_tag"),
            "digest": defender.get("digest"),
            "model_show_sha256": defender.get("model_show_sha256"),
            "prompt_template_sha256": defender.get("prompt_template_sha256"),
            "temperature": defender.get("temperature"),
            "ollama_seed": defender.get("seed"),
            "defender_ai_enabled": defender.get("enabled"),
            "attacker_ai_enabled": attacker.get("enabled"),
            "trace_records": defender.get("trace_records"),
        }
    )
    return summary


def exit_code_summary(directory: Path) -> dict[str, Any] | None:
    path = directory / "exit_code.json"
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    return {
        "condition": data.get("condition"),
        "container_name": data.get("container_name"),
        "exit_code": data.get("exit_code"),
        "started_utc": data.get("started_utc"),
        "ended_utc": data.get("ended_utc"),
        "duration_seconds": data.get("duration_seconds"),
    }


# ---------------------------------------------------------------------------
# E1 reference (sealed reanalysis) and consistency check
# ---------------------------------------------------------------------------


def load_e1_reference(root: Path = ROOT) -> dict[str, Any]:
    path = root / E1_REANALYSIS_JSON
    sealed = json.loads(path.read_text(encoding="utf-8-sig"))
    confirmatory = json.loads(
        (root / CONFIRMATORY_DIR / "confirmatory_statistics.json").read_text(
            encoding="utf-8-sig"
        )
    )

    def budgets(arm_label: str) -> dict[str, Any]:
        rc = confirmatory["conditions"][arm_label]["run_config"]
        defender = (rc.get("reproducibility") or {}).get("defender_ai") or {}
        keys = (
            "llm_mode",
            "defender_llm_model",
            "llm_timeout",
            "llm_num_predict",
            "llm_num_ctx",
            "llm_keep_alive",
            "llm_gate_mode",
            "llm_placement",
            "llm_block_threshold",
            "llm_boundary_margin",
            "ml_weight",
            "seeds",
            "time_regime",
            "attack_modes",
            "attacker_llm_model",
        )
        out = {key: rc.get(key) for key in keys}
        out["digest"] = defender.get("digest")
        out["resolved_model_tag"] = defender.get("resolved_model_tag")
        out["prompt_template_sha256"] = defender.get("prompt_template_sha256")
        out["temperature"] = defender.get("temperature")
        out["ollama_seed"] = defender.get("seed")
        return out

    seed_metric_means = {
        metric: {
            "A": row["mean_A"],
            "B_star": row["mean_B_star"],
            "seed_values_A": row["seed_values_A"],
            "seed_values_B_star": row["seed_values_B_star"],
        }
        for metric, row in sealed["seed_level_comparisons"].items()
    }
    return {
        "source_path": E1_REANALYSIS_JSON.as_posix(),
        "source_sha256": e1.sha256_file(path),
        "e1_analysis_script": "scripts/e1_reanalysis.py",
        "e1_analysis_script_sha256_recorded": sealed["metadata"]
        .get("analysis_script_sha256"),
        "seeds": sealed["metadata"].get("seeds"),
        "bootstrap_seed": sealed["metadata"].get("bootstrap_seed"),
        "bootstrap_replicates": sealed["metadata"].get("bootstrap_replicates"),
        "budgets": {"A": budgets("A"), "B*": budgets("B*")},
        "common_denominator": {
            "attack_campaigns_per_arm": sealed["common_denominator"][
                "attack_campaigns_per_arm"
            ],
            "A": sealed["common_denominator"]["A"],
            "B_star": sealed["common_denominator"]["B_star"],
            "delta_B_minus_A": sealed["common_denominator"]["delta_B_minus_A"],
            "delta_ci95_template_cluster_bootstrap": sealed["common_denominator"][
                "delta_ci95_template_cluster_bootstrap"
            ],
        },
        "conditional_denominator": {
            "A": sealed["conditional_denominator"]["A"],
            "B_star": sealed["conditional_denominator"]["B_star"],
            "delta_B_minus_A": sealed["conditional_denominator"]["delta_B_minus_A"],
        },
        "friction": {
            "A": sealed["friction"]["A"],
            "B_star": sealed["friction"]["B_star"],
        },
        "llm_operations": {
            "A": sealed["llm_operations"]["A"],
            "B_star": sealed["llm_operations"]["B_star"],
        },
        "blocked_before_objective_count": sealed["blocked_before_objective"]["count"],
        "paired_tests_common_template": sealed["paired_tests"][
            "common_denominator_template_level"
        ],
        "seed_metric_means": seed_metric_means,
    }


def e1_reference_check(
    e1_arms: dict[str, Any],
    sealed: dict[str, Any],
    seed_tables: dict[str, dict[int, dict[str, Any]]],
) -> dict[str, Any]:
    """Confirm that the E1 arms re-read from raw reproduce the sealed E1 values."""
    checks: dict[str, Any] = {
        "sealed_reference": E1_REANALYSIS_JSON.as_posix(),
        "arm_counts": {},
        "seed_metric_max_abs_diff": 0.0,
        "seed_metrics_match_within_1e-12": True,
    }
    for key, sealed_key in (("A", "A"), ("B_star", "B_star")):
        arm = e1_arms[key]
        attack = arm.attack_rows
        objective = [r for r in attack if r["campaign_id"] in arm.objective_ids]
        common_blocked = sum(1 for r in attack if r["blocked"])
        objective_blocked = sum(1 for r in objective if r["blocked"])
        detected = sum(1 for r in attack if r["detected"])
        sealed_common = sealed["common_denominator"][sealed_key]
        sealed_cond = sealed["conditional_denominator"][sealed_key]
        checks["arm_counts"][key] = {
            "attack_campaigns": len(attack),
            "common_blocked": common_blocked,
            "common_block_rate": e1.safe_rate(common_blocked, len(attack)),
            "sealed_common_blocked": sealed_common["blocked"],
            "common_matches_sealed": common_blocked == sealed_common["blocked"],
            "objective_recorded": len(objective),
            "objective_blocked": objective_blocked,
            "sealed_objective_recorded": sealed_cond["objective_recorded"],
            "sealed_objective_blocked": sealed_cond["blocked"],
            "objective_matches_sealed": (
                len(objective) == sealed_cond["objective_recorded"]
                and objective_blocked == sealed_cond["blocked"]
            ),
            "detected": detected,
            "detection_rate": e1.safe_rate(detected, len(attack)),
        }
        for metric in e1.METRIC_NAMES:
            sealed_values = sealed["seed_level_comparisons"][metric][
                f"seed_values_{sealed_key}"
            ]
            for index, seed in enumerate(SEEDS):
                sealed_value = sealed_values[index]
                value = seed_tables[key][seed].get(metric)
                if sealed_value is None and value is None:
                    continue
                if sealed_value is None or value is None:
                    diff = 1.0
                else:
                    diff = abs(float(sealed_value) - float(value))
                checks["seed_metric_max_abs_diff"] = max(
                    checks["seed_metric_max_abs_diff"], diff
                )
                if diff > 1e-12:
                    checks["seed_metrics_match_within_1e-12"] = False
    script_path = ROOT / "scripts" / "e1_reanalysis.py"
    checks["e1_script_sha256_actual"] = e1.sha256_file(script_path)
    checks["e1_script_sha256_recorded"] = sealed["metadata"].get(
        "analysis_script_sha256"
    )
    checks["e1_script_matches_recorded"] = (
        checks["e1_script_sha256_actual"] == checks["e1_script_sha256_recorded"]
    )
    return checks


# ---------------------------------------------------------------------------
# Conditional denominator decomposition (E1 computation + empty-subset guard)
# ---------------------------------------------------------------------------


def _delta_opt(later: float | None, earlier: float | None) -> float | None:
    if later is None or earlier is None:
        return None
    return later - earlier


def conditional_denominator_block(
    arms: dict[str, Any],
    pairs: list[dict[str, Any]],
    templates: list[dict[str, Any]],
) -> dict[str, Any]:
    """E1's conditional-denominator function, with an empty-subset guard.

    ``e1.conditional_denominator_block`` is called unchanged whenever both
    decomposition subsets are non-empty (exact reuse).  E2 llama3-groq has 0
    A-only objective instances; there both rates are ``None`` and E1's
    ``safe_rate(...) - safe_rate(...)`` raises ``TypeError``.  In that case the
    guarded copy below is used, which sets the delta to ``None`` and otherwise
    performs the same calls in the same order.
    """
    shared = [
        p for p in pairs if p["a_objective_recorded"] and p["b_objective_recorded"]
    ]
    a_only = [
        p for p in pairs if p["a_objective_recorded"] and not p["b_objective_recorded"]
    ]
    if shared and a_only:
        return e1.conditional_denominator_block(arms, pairs, templates)
    return _conditional_denominator_block_guarded(arms, pairs, templates)


def _conditional_denominator_block_guarded(
    arms: dict[str, Any],
    pairs: list[dict[str, Any]],
    templates: list[dict[str, Any]],
) -> dict[str, Any]:
    """Copy of E1's conditional-denominator computation with ``None``-safe deltas."""
    a_arm, b_arm = arms["A"], arms["B_star"]
    a_attack = a_arm.attack_rows
    b_attack = b_arm.attack_rows
    a_obj = [r for r in a_attack if r["campaign_id"] in a_arm.objective_ids]
    b_obj = [r for r in b_attack if r["campaign_id"] in b_arm.objective_ids]
    a_blocked = sum(1 for r in a_obj if r["blocked"])
    b_blocked = sum(1 for r in b_obj if r["blocked"])
    a_wilson = e1.wilson_ci(a_blocked, len(a_obj))
    b_wilson = e1.wilson_ci(b_blocked, len(b_obj))
    delta = _delta_opt(
        e1.safe_rate(b_blocked, len(b_obj)), e1.safe_rate(a_blocked, len(a_obj))
    )

    seed_values_a = []
    seed_values_b = []
    for seed in SEEDS:
        sa = [r for r in a_obj if e1.seed_of(r["campaign_id"]) == seed]
        sb = [r for r in b_obj if e1.seed_of(r["campaign_id"]) == seed]
        seed_values_a.append(
            e1.safe_rate(sum(1 for r in sa if r["blocked"]), len(sa))
        )
        seed_values_b.append(
            e1.safe_rate(sum(1 for r in sb if r["blocked"]), len(sb))
        )
    seed_diffs = [
        b - a
        for a, b in zip(seed_values_a, seed_values_b)
        if a is not None and b is not None
    ]
    seed_boot = e1.bootstrap_mean_ci(
        seed_diffs, seed=BOOTSTRAP_SEED + 600, replicates=BOOTSTRAP_REPLICATES
    )

    def cluster_obs(cluster: list[dict[str, Any]]) -> list[dict[str, Any]]:
        obs = []
        for p in cluster:
            obs.append(
                {
                    "a_rec": int(p["a_objective_recorded"]),
                    "a_blk": int(p["a_objective_recorded"] and p["a_blocked"]),
                    "b_rec": int(p["b_objective_recorded"]),
                    "b_blk": int(p["b_objective_recorded"] and p["b_blocked"]),
                }
            )
        return obs

    clusters = [
        cluster_obs([p for p in pairs if p["template_id"] == t["template_id"]])
        for t in templates
    ]

    def statistic(obs: list[dict[str, Any]]) -> float | None:
        a_den = sum(o["a_rec"] for o in obs)
        b_den = sum(o["b_rec"] for o in obs)
        if a_den == 0 or b_den == 0:
            return None
        return (sum(o["b_blk"] for o in obs) / b_den) - (
            sum(o["a_blk"] for o in obs) / a_den
        )

    cluster_boot = e1.cluster_bootstrap_ci(
        clusters, statistic, seed=BOOTSTRAP_SEED + 1, replicates=BOOTSTRAP_REPLICATES
    )

    shared = [
        p for p in pairs if p["a_objective_recorded"] and p["b_objective_recorded"]
    ]
    a_only = [
        p for p in pairs if p["a_objective_recorded"] and not p["b_objective_recorded"]
    ]
    b_only = [
        p for p in pairs if p["b_objective_recorded"] and not p["a_objective_recorded"]
    ]
    shared_a_blocked = sum(1 for p in shared if p["a_blocked"])
    shared_b_blocked = sum(1 for p in shared if p["b_blocked"])
    a_only_a_blocked = sum(1 for p in a_only if p["a_blocked"])
    a_only_b_blocked = sum(1 for p in a_only if p["b_blocked"])

    def subset_boot(subset: list[dict[str, Any]], *, offset: int) -> dict[str, Any]:
        ids = {p["template_id"] for p in subset}
        sub_clusters = [
            [
                {"a": int(p["a_blocked"]), "b": int(p["b_blocked"])}
                for p in subset
                if p["template_id"] == t["template_id"]
            ]
            for t in templates
            if t["template_id"] in ids
        ]

        def sub_stat(obs: list[dict[str, Any]]) -> float | None:
            if not obs:
                return None
            return (sum(o["b"] for o in obs) / len(obs)) - (
                sum(o["a"] for o in obs) / len(obs)
            )

        return e1.cluster_bootstrap_ci(
            sub_clusters,
            sub_stat,
            seed=BOOTSTRAP_SEED + offset,
            replicates=BOOTSTRAP_REPLICATES,
        )

    shared_boot = subset_boot(shared, offset=2)
    a_only_boot = subset_boot(a_only, offset=3)

    return {
        "definition": (
            "Preregistered primary: blocked among attack campaigns with at least one "
            "objective_event action row in that arm's actions.jsonl. The denominator is "
            "arm-dependent because adaptive campaigns blocked before the objective step "
            "never select the planned objective action."
        ),
        "A": {
            "objective_recorded": len(a_obj),
            "blocked": a_blocked,
            "rate": e1.safe_rate(a_blocked, len(a_obj)),
            "wilson_ci95": a_wilson["ci95"],
        },
        "B_star": {
            "objective_recorded": len(b_obj),
            "blocked": b_blocked,
            "rate": e1.safe_rate(b_blocked, len(b_obj)),
            "wilson_ci95": b_wilson["ci95"],
        },
        "delta_B_minus_A": delta,
        "delta_ci95_seed_bootstrap": seed_boot,
        "delta_ci95_template_cluster_bootstrap": cluster_boot["ci95"],
        "template_cluster_bootstrap": {
            "clusters": len(clusters),
            "replicates": cluster_boot["replicates"],
            "valid": cluster_boot["valid"],
            "mean": cluster_boot.get("mean"),
            "seed": BOOTSTRAP_SEED + 1,
        },
        "seed_level_values": {"A": seed_values_a, "B_star": seed_values_b},
        "seed_distinct_values": {
            "A": len({round(v, 12) for v in seed_values_a if v is not None}),
            "B_star": len({round(v, 12) for v in seed_values_b if v is not None}),
        },
        "decomposition": {
            "shared_objective_instances": {
                "n": len(shared),
                "A_blocked": shared_a_blocked,
                "A_rate": e1.safe_rate(shared_a_blocked, len(shared)),
                "B_star_blocked": shared_b_blocked,
                "B_star_rate": e1.safe_rate(shared_b_blocked, len(shared)),
                "delta_B_minus_A": _delta_opt(
                    e1.safe_rate(shared_b_blocked, len(shared)),
                    e1.safe_rate(shared_a_blocked, len(shared)),
                ),
                "delta_ci95_template_cluster_bootstrap": shared_boot["ci95"],
            },
            "A_only_objective_instances": {
                "n": len(a_only),
                "A_blocked": a_only_a_blocked,
                "A_rate": e1.safe_rate(a_only_a_blocked, len(a_only)),
                "B_star_blocked": a_only_b_blocked,
                "B_star_rate": e1.safe_rate(a_only_b_blocked, len(a_only)),
                "delta_B_minus_A": _delta_opt(
                    e1.safe_rate(a_only_b_blocked, len(a_only)),
                    e1.safe_rate(a_only_a_blocked, len(a_only)),
                ),
                "note": (
                    "campaigns where the reference arm recorded an objective_event "
                    "action but the treatment arm blocked before the objective step "
                    "was selected; treatment outcomes are measured on the same "
                    "instances."
                ),
                "delta_ci95_template_cluster_bootstrap": a_only_boot["ci95"],
            },
            "B_only_objective_instances": {"n": len(b_only)},
            "identity_check": {
                "A_denominator": len(a_obj),
                "shared_plus_A_only": len(shared) + len(a_only),
                "A_blocked": a_blocked,
                "shared_plus_A_only_A_blocked": shared_a_blocked + a_only_a_blocked,
                "B_star_denominator": len(b_obj),
                "shared_plus_B_only": len(shared) + len(b_only),
                "B_star_blocked": b_blocked,
                "shared_plus_B_only_B_blocked": shared_b_blocked
                + sum(1 for p in b_only if p["b_blocked"]),
            },
        },
    }


# ---------------------------------------------------------------------------
# Supplementary paired test: attack-campaign detection
# ---------------------------------------------------------------------------


def detection_paired_tests(
    pairs: list[dict[str, Any]], templates: list[dict[str, Any]]
) -> dict[str, Any]:
    """Template-level and pair-level exact McNemar for attack detection rate.

    Not part of E1's ``paired_tests`` (which covers blocking only); uses the
    same discordant-pair definitions and the same E1 statistical helpers.
    b = reference detected and treatment did not; c = reference did not detect
    and treatment detected.
    """
    by_template: dict[str, dict[str, int]] = defaultdict(lambda: {"b": 0, "c": 0})
    for p in pairs:
        if p["a_detected"] and not p["b_detected"]:
            by_template[p["template_id"]]["b"] += 1
        elif (not p["a_detected"]) and p["b_detected"]:
            by_template[p["template_id"]]["c"] += 1
    # b = instances where the reference detected and the treatment did not;
    # c = instances where the reference did not detect and the treatment did.
    b_pairs = sum(v["b"] for v in by_template.values())
    c_pairs = sum(v["c"] for v in by_template.values())
    # Same template-level rule as E1's paired_tests block comparison: a template
    # is discordant when the number of instances favouring one arm exceeds the
    # number favouring the other.
    disc_b = sorted(t for t, v in by_template.items() if v["b"] > v["c"])
    disc_c = sorted(t for t, v in by_template.items() if v["c"] > v["b"])
    return {
        "pair_level": {
            "n_pairs": len(pairs),
            "b_reference_detected_treatment_not": b_pairs,
            "c_reference_not_treatment_detected": c_pairs,
            "mcnemar_exact_two_sided_p": e1.mcnemar_exact_two_sided(b_pairs, c_pairs),
            "mcnemar_chi2_continuity_corrected": e1.mcnemar_chi2(
                b_pairs, c_pairs, continuity=True
            ),
            "mcnemar_chi2_uncorrected": e1.mcnemar_chi2(
                b_pairs, c_pairs, continuity=False
            ),
            "caveat": (
                "pair-level rows repeat 10 seeds inside each template; reported "
                "for transparency only, the template-level test is cluster-aware."
            ),
        },
        "template_level": {
            "n_templates": len(templates),
            "b_reference_detected_treatment_not": len(disc_b),
            "c_reference_not_treatment_detected": len(disc_c),
            "discordant_templates_preference_reference": disc_b,
            "discordant_templates_preference_treatment": disc_c,
            "mcnemar_exact_two_sided_p": e1.mcnemar_exact_two_sided(
                len(disc_b), len(disc_c)
            ),
            "mcnemar_chi2_continuity_corrected": e1.mcnemar_chi2(
                len(disc_b), len(disc_c), continuity=True
            ),
            "mcnemar_chi2_uncorrected": e1.mcnemar_chi2(
                len(disc_b), len(disc_c), continuity=False
            ),
        },
    }


# ---------------------------------------------------------------------------
# Seed-level sign-flip summary (E1's seed_sign_flip_floor with computed text)
# ---------------------------------------------------------------------------


def seed_sign_flip_summary(comparisons: dict[str, Any]) -> dict[str, Any]:
    raw = {
        metric: comparisons[metric]["paired_two_sided_permutation_p"]
        for metric in e1.METRIC_NAMES
    }
    holm = {
        metric: comparisons[metric]["holm_adjusted_p"] for metric in e1.METRIC_NAMES
    }
    floor = 2.0 / (2 ** len(SEEDS))
    max_holm_floor = min(1.0, floor * len(e1.METRIC_NAMES))
    return {
        "n_seeds": len(SEEDS),
        "p_value_floor_two_sided_sign_flip": floor,
        "n_metrics": len(e1.METRIC_NAMES),
        "metrics_at_floor_raw": sorted(
            m for m, v in raw.items() if v is not None and abs(v - floor) < 1e-12
        ),
        "metrics_at_floor_holm": sorted(
            m
            for m, v in holm.items()
            if v is not None and abs(v - max_holm_floor) < 1e-12
        ),
        "observed_raw_p_values": sorted({v for v in raw.values() if v is not None}),
        "observed_holm_p_values": sorted(
            {v for v in holm.values() if v is not None}
        ),
        "disclosure": (
            "Exact two-sided paired sign-flip p over all 2^10 sign assignments. "
            "The floor 2/2^10 = 0.001953 is attained only when all ten seed "
            "differences share one sign and none is zero; Holm across 14 metrics "
            "at the floor is 0.027344, the smallest attainable adjusted value. "
            "Values above the floor reflect seed-to-seed variation; effect sizes "
            "and raw counts remain the primary evidence."
        ),
    }


# ---------------------------------------------------------------------------
# Arm summaries, friction, LLM operations and fallback diagnostics
# ---------------------------------------------------------------------------


def arm_overview(arm: Any) -> dict[str, Any]:
    attack = arm.attack_rows
    objective = [r for r in attack if r["campaign_id"] in arm.objective_ids]
    common_blocked = sum(1 for r in attack if r["blocked"])
    objective_blocked = sum(1 for r in objective if r["blocked"])
    detected = sum(1 for r in attack if r["detected"])
    return {
        "attack_campaigns": len(attack),
        "normal_campaigns": len(arm.normal_rows),
        "common_blocked": common_blocked,
        "common_block_rate": e1.safe_rate(common_blocked, len(attack)),
        "common_wilson_ci95": e1.wilson_ci(common_blocked, len(attack))["ci95"],
        "objective_recorded": len(objective),
        "objective_blocked": objective_blocked,
        "objective_block_rate": e1.safe_rate(objective_blocked, len(objective)),
        "objective_wilson_ci95": e1.wilson_ci(objective_blocked, len(objective))[
            "ci95"
        ],
        "detected": detected,
        "detection_rate": e1.safe_rate(detected, len(attack)),
        "detection_wilson_ci95": e1.wilson_ci(detected, len(attack))["ci95"],
    }


def outcome_tier_counts(arm: Any) -> dict[str, Any]:
    counts = Counter(r["outcome_tier"] for r in arm.attack_rows)
    tiers = {name: int(counts.get(name, 0)) for name in OUTCOME_TIERS}
    return {
        "campaigns": len(arm.attack_rows),
        "tiers": tiers,
        "rates": {
            name: e1.safe_rate(tiers[name], len(arm.attack_rows))
            for name in OUTCOME_TIERS
        },
    }


def arm_friction(arm: Any) -> dict[str, Any]:
    friction = e1.event_level_metrics(arm)
    # compact mirror with only values used by the report/tables
    return friction


def arm_llm_operations(arm: Any) -> dict[str, Any]:
    return e1.llm_operations(arm)


def _classify_fallback(
    error: str | None, eval_count: int | None, num_predict: int | None
) -> dict[str, Any]:
    text = str(error or "")
    head, _, rest = text.partition(":")
    hit_cap = (
        (eval_count == num_predict)
        if (eval_count is not None and num_predict is not None)
        else None
    )
    if head == "JSONDecodeError":
        match = re.match(r"\s*(.*?): line \d+ column \d+ \(char \d+\)", rest)
        subtype = match.group(1).strip() if match else rest.strip()[:60]
        detail = {
            "Unterminated string starting at": "unterminated_string",
            "Expecting ',' delimiter": "expecting_comma_delimiter",
            "Expecting property name enclosed in double quotes": (
                "expecting_property_name_enclosed_in_double_quotes"
            ),
            "Expecting value": "expecting_value",
        }.get(subtype, "other_json_decode_error")
        return {
            "error_type": "JSONDecodeError",
            "cause_group": "json_parse_error",
            "cause_detail": detail,
            "hit_num_predict_cap": hit_cap,
        }
    if head == "ValueError":
        detail = (
            "evidence_cites_unknown_fields"
            if "unknown fields" in rest
            else rest.strip()[:60] or "value_error"
        )
        return {
            "error_type": "ValueError",
            "cause_group": "schema_validation_error",
            "cause_detail": detail,
            "hit_num_predict_cap": hit_cap,
        }
    if head == "HTTPError":
        match = re.search(r"HTTP Error (\d+)", rest)
        detail = f"http_{match.group(1)}" if match else rest.strip()[:40]
        return {
            "error_type": "HTTPError",
            "cause_group": "http_error",
            "cause_detail": detail,
            "hit_num_predict_cap": hit_cap,
        }
    if head == "URLError":
        detail = (
            "urlopen_error_errno_101_network_unreachable"
            if "Network is unreachable" in rest
            else rest.strip()[:60] or "url_error"
        )
        return {
            "error_type": "URLError",
            "cause_group": "network_error",
            "cause_detail": detail,
            "hit_num_predict_cap": hit_cap,
        }
    if head == "TimeoutError":
        return {
            "error_type": "TimeoutError",
            "cause_group": "timeout",
            "cause_detail": "timed_out",
            "hit_num_predict_cap": hit_cap,
        }
    return {
        "error_type": head or "none",
        "cause_group": "other",
        "cause_detail": text[:80] or "no_error_message",
        "hit_num_predict_cap": hit_cap,
    }


def llm_extra(arm: Any) -> dict[str, Any]:
    """Fallback causes, 100-campaign fallback trend, per-seed fallback, latency."""
    traces = arm.raw["ai_traces"]
    fallbacks = [t for t in traces if e1.truth(t.get("fallback"))]
    accepted = [t for t in traces if e1.truth(t.get("accepted"))]
    request_options = [
        t.get("request_options") or {} for t in traces
    ]
    num_predict_values = sorted({o.get("num_predict") for o in request_options})
    timeout_values = sorted({o.get("timeout_seconds") for o in request_options})
    num_predict = num_predict_values[0] if len(num_predict_values) == 1 else None

    classified = []
    for t in fallbacks:
        usage = t.get("ollama_usage") or {}
        item = _classify_fallback(
            t.get("error"), usage.get("eval_count"), num_predict
        )
        item["eval_count"] = usage.get("eval_count")
        classified.append(item)

    def _lat(values: list[float]) -> dict[str, Any]:
        return {
            "n": len(values),
            "min": min(values) if values else None,
            "p50": e1.quantile(values, 0.50),
            "p95": e1.quantile(values, 0.95),
            "mean": e1.mean(values),
            "max": max(values) if values else None,
        }

    fb_lat = [
        float(t["latency_ms"]) for t in fallbacks if isinstance(t.get("latency_ms"), (int, float))
    ]
    acc_lat = [
        float(t["latency_ms"]) for t in accepted if isinstance(t.get("latency_ms"), (int, float))
    ]
    all_lat = [
        float(t["latency_ms"]) for t in traces if isinstance(t.get("latency_ms"), (int, float))
    ]
    by_group = Counter(c["cause_group"] for c in classified)
    by_detail = Counter(
        (c["cause_group"], c["cause_detail"], c["error_type"]) for c in classified
    )
    by_type = Counter(c["error_type"] for c in classified)
    hit_cap = sum(1 for c in classified if c["hit_num_predict_cap"] is True)
    response_nonempty = sum(
        1 for t in fallbacks if str(t.get("response_raw") or "").strip()
    )
    response_empty = len(fallbacks) - response_nonempty

    # Fallback trend by 100 campaigns in progress.jsonl completion order.
    progress_completed = [
        r for r in arm.raw["progress"] if r.get("event") == "campaign_completed"
    ]
    order = [str(r["campaign_id"]) for r in progress_completed]
    calls_by_campaign = Counter(str(t["campaign_id"]) for t in traces)
    accepted_by_campaign = Counter(str(t["campaign_id"]) for t in accepted)
    fallback_by_campaign = Counter(str(t["campaign_id"]) for t in fallbacks)
    blocks: list[dict[str, Any]] = []
    for start in range(0, len(order), FALLBACK_BLOCK_SIZE):
        ids = order[start : start + FALLBACK_BLOCK_SIZE]
        calls = sum(calls_by_campaign[cid] for cid in ids)
        fb = sum(fallback_by_campaign[cid] for cid in ids)
        acc = sum(accepted_by_campaign[cid] for cid in ids)
        blocks.append(
            {
                "block_index": start // FALLBACK_BLOCK_SIZE,
                "campaigns_from": start + 1,
                "campaigns_to": start + len(ids),
                "campaigns": len(ids),
                "calls": calls,
                "accepted": acc,
                "fallbacks": fb,
                "fallback_rate": e1.safe_rate(fb, calls),
                "case_ids": sorted(
                    {arm.row_by_cid[cid]["case_id"] for cid in ids}
                ),
            }
        )

    per_seed: list[dict[str, Any]] = []
    for seed in SEEDS:
        seed_traces = [
            t for t in traces if e1.seed_of(str(t.get("campaign_id"))) == seed
        ]
        seed_fb = sum(1 for t in seed_traces if e1.truth(t.get("fallback")))
        seed_acc = sum(1 for t in seed_traces if e1.truth(t.get("accepted")))
        per_seed.append(
            {
                "seed": seed,
                "calls": len(seed_traces),
                "accepted": seed_acc,
                "fallbacks": seed_fb,
                "fallback_rate": e1.safe_rate(seed_fb, len(seed_traces)),
            }
        )

    return {
        "request_options": {
            "num_predict_values": num_predict_values,
            "timeout_seconds_values": timeout_values,
            "consistent_num_predict": len(num_predict_values) == 1,
            "consistent_timeout_seconds": len(timeout_values) == 1,
            "num_predict": num_predict,
            "timeout_seconds": timeout_values[0] if len(timeout_values) == 1 else None,
        },
        "calls": len(traces),
        "accepted": len(accepted),
        "fallbacks": len(fallbacks),
        "fallback_rate": e1.safe_rate(len(fallbacks), len(traces)),
        "by_error_type": dict(sorted(by_type.items())),
        "by_cause_group": dict(sorted(by_group.items())),
        "by_cause_detail": [
            {
                "cause_group": group,
                "cause_detail": detail,
                "error_type": error_type,
                "count": count,
                "share_of_fallbacks": e1.safe_rate(count, len(fallbacks)),
                "share_of_calls": e1.safe_rate(count, len(traces)),
            }
            for (group, detail, error_type), count in sorted(
                by_detail.items(), key=lambda kv: (-kv[1], kv[0])
            )
        ],
        "hit_num_predict_cap": {
            "count": hit_cap,
            "num_predict": num_predict,
            "share_of_fallbacks": e1.safe_rate(hit_cap, len(fallbacks)),
        },
        "response_raw_nonempty": response_nonempty,
        "response_raw_empty": response_empty,
        "latency_ms": {
            "all": _lat(all_lat),
            "fallback": _lat(fb_lat),
            "accepted": _lat(acc_lat),
        },
        "fallback_by_100_campaigns": {
            "block_size": FALLBACK_BLOCK_SIZE,
            "ordering": "progress.jsonl campaign_completed order (completion order)",
            "blocks": blocks,
        },
        "fallback_by_seed": per_seed,
    }


def fallback_equivalence(arm: Any, reference_arm: Any) -> dict[str, Any]:
    """How fallback records relate to the deterministic (arm A) assessment."""
    traces = arm.raw["ai_traces"]
    fallback_ids = [
        str(t["event_id"]) for t in traces if e1.truth(t.get("fallback"))
    ]
    accepted_ids = [
        str(t["event_id"]) for t in traces if e1.truth(t.get("accepted"))
    ]

    def _ref_decision(eid: str) -> dict[str, Any] | None:
        return reference_arm.decision_by_event.get(eid)

    same_assessment = sum(
        1
        for eid in fallback_ids
        if arm.decision_by_event.get(eid, {}).get("assessment")
        == arm.trace_by_event.get(eid, {}).get("fallback_assessment")
    )
    payload_same_fb = [
        eid
        for eid in fallback_ids
        if eid in reference_arm.events_by_id
        and arm.events_by_id.get(eid) == reference_arm.events_by_id[eid]
    ]
    payload_same_fb_same_decision = sum(
        1
        for eid in payload_same_fb
        if _ref_decision(eid) is not None
        and arm.decision_by_event[eid].get("decision")
        == _ref_decision(eid).get("decision")
    )
    fb_same_decision_all = sum(
        1
        for eid in fallback_ids
        if _ref_decision(eid) is not None
        and arm.decision_by_event[eid].get("decision")
        == _ref_decision(eid).get("decision")
    )
    accepted_changed = [
        eid
        for eid in accepted_ids
        if _ref_decision(eid) is not None
        and arm.decision_by_event[eid].get("decision")
        != _ref_decision(eid).get("decision")
    ]
    transitions = Counter(
        (
            str(_ref_decision(eid).get("decision")),
            str(arm.decision_by_event[eid].get("decision")),
        )
        for eid in accepted_changed
    )
    accepted_payload_same = sum(
        1
        for eid in accepted_ids
        if eid in reference_arm.events_by_id
        and arm.events_by_id.get(eid) == reference_arm.events_by_id[eid]
    )
    accepted_payload_same_changed = sum(
        1
        for eid in accepted_changed
        if eid in reference_arm.events_by_id
        and arm.events_by_id.get(eid) == reference_arm.events_by_id[eid]
    )
    common_events = sorted(set(arm.events_by_id) & set(reference_arm.events_by_id))
    payload_identical_events = sum(
        1
        for eid in common_events
        if arm.events_by_id[eid] == reference_arm.events_by_id[eid]
    )
    return {
        "fallback_events": len(fallback_ids),
        "fallback_decision_equals_trace_fallback_assessment": same_assessment,
        "fallback_decision_equals_reference_same_event_id": fb_same_decision_all,
        "fallback_event_payload_identical_to_reference": len(payload_same_fb),
        "fallback_payload_identical_and_decision_equal_reference": (
            payload_same_fb_same_decision
        ),
        "fallback_event_payload_different_from_reference": len(fallback_ids)
        - len(payload_same_fb),
        "accepted_events": len(accepted_ids),
        "accepted_event_payload_identical_to_reference": accepted_payload_same,
        "accepted_decision_changes_vs_reference": len(accepted_changed),
        "accepted_decision_change_transitions": [
            {"reference_decision": ref, "treatment_decision": treat, "count": count}
            for (ref, treat), count in sorted(transitions.items())
        ],
        "accepted_payload_identical_decision_changes": accepted_payload_same_changed,
        "events_common_with_reference": len(common_events),
        "events_payload_identical_to_reference": payload_identical_events,
        "events_payload_different_from_reference": len(common_events)
        - payload_identical_events,
        "note": (
            "Reference decisions are arm A's recorded decisions for the same "
            "event_id. In adaptive campaigns a block changes the attacker's later "
            "branch, so a post-block event_id can carry a different event payload "
            "than in arm A; payload identity is reported separately."
        ),
    }


# ---------------------------------------------------------------------------
# Paired analysis for one (reference, treatment) pair
# ---------------------------------------------------------------------------


def analyze_pair(
    reference_arm: Any,
    treatment_arm: Any,
    reference_seed_metrics: dict[int, dict[str, Any]],
    treatment_seed_metrics: dict[int, dict[str, Any]],
    reference_friction: dict[str, Any],
    treatment_friction: dict[str, Any],
) -> dict[str, Any]:
    arms = {"A": reference_arm, "B_star": treatment_arm}
    pairs, templates = e1.build_template_pairs(arms)
    common = e1.common_denominator_block(arms, pairs, templates)
    conditional = conditional_denominator_block(arms, pairs, templates)
    bbo = e1.blocked_before_objective(arms, pairs)
    scenario = e1.scenario_stratified(arms, pairs)
    paired = e1.paired_tests(arms, pairs, templates)
    detection = detection_paired_tests(pairs, templates)
    comparisons = e1.paired_comparisons_from_seed_metrics(
        reference_seed_metrics, treatment_seed_metrics
    )
    variance = e1.seed_variance_summary(comparisons)
    friction_seed_mean = {
        metric: {
            key: comparisons[metric][key]
            for key in (
                "n_pairs",
                "seed_values_A",
                "seed_values_B_star",
                "mean_A",
                "mean_B_star",
                "delta_B_star_minus_A",
                "delta_ci95",
                "paired_two_sided_permutation_p",
                "holm_adjusted_p",
            )
        }
        for metric in e1.FRICTION_METRICS
    }
    return {
        "common_denominator": common,
        "conditional_denominator": conditional,
        "blocked_before_objective": bbo,
        "scenario_stratified": scenario,
        "paired_tests": paired,
        "detection_paired_tests": detection,
        "seed_level_comparisons": comparisons,
        "seed_variance": variance,
        "seed_sign_flip_summary": seed_sign_flip_summary(comparisons),
        "friction": {"reference": reference_friction, "treatment": treatment_friction},
        "preregistered_friction_seed_mean": friction_seed_mean,
    }


# ---------------------------------------------------------------------------
# Input hashes
# ---------------------------------------------------------------------------


def input_hashes(e1_arms: dict[str, Any], e2_arms: dict[str, ExtArm], root: Path) -> dict[str, str]:
    """SHA-256 of every input file read by the script (relative POSIX paths)."""
    hashes: dict[str, str] = {}
    for key in MODEL_ORDER:
        directory = e2_arms[key].condition_dir
        for path in sorted(directory.iterdir()):
            if path.is_file():
                hashes[path.relative_to(root).as_posix()] = e1.sha256_file(path)
    for key in ("A", "B_star"):
        raw_dir = root / CONFIRMATORY_DIR / "raw" / e1_arms[key].dir_name
        for path in sorted(raw_dir.glob("*.jsonl.gz")):
            hashes[path.relative_to(root).as_posix()] = e1.sha256_file(path)
        sums_path = root / CONFIRMATORY_DIR / e1_arms[key].dir_name / "SHA256SUMS.txt"
        hashes[sums_path.relative_to(root).as_posix()] = e1.sha256_file(sums_path)
    for extra in (
        CONFIRMATORY_DIR / "confirmatory_statistics.json",
        E1_REANALYSIS_JSON,
        Path("scripts/e1_reanalysis.py"),
    ):
        path = root / extra
        hashes[extra.as_posix()] = e1.sha256_file(path)
    return hashes


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------


def fmt(value: Any, digits: int = 4) -> str:
    if value is None:
        return "NA"
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def write_csv(
    path: Path, rows: list[dict[str, Any]], fieldnames: list[str] | None = None
) -> None:
    if not rows:
        raise ValueError(f"no rows for {path}")
    fields = fieldnames or list(rows[0].keys())
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)
    path.write_text(buffer.getvalue(), encoding="utf-8", newline="")


def build_output_tables(result: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    tables: dict[str, list[dict[str, Any]]] = {}
    arms = result["arms"]

    # 1. Arm overview
    overview_rows = []
    for key in ARM_ORDER:
        arm = arms[key]
        ov = arm["overview"]
        budget = arm["budget"]
        overview_rows.append(
            {
                "arm": key,
                "label": arm["label"],
                "source": arm["source"],
                "llm_model": budget.get("defender_llm_model"),
                "llm_mode": budget.get("llm_mode"),
                "llm_timeout_s": budget.get("llm_timeout"),
                "llm_num_predict": budget.get("llm_num_predict"),
                "llm_num_ctx": budget.get("llm_num_ctx"),
                "llm_block_threshold": budget.get("llm_block_threshold"),
                "ml_weight": budget.get("ml_weight"),
                "attack_campaigns": ov["attack_campaigns"],
                "common_blocked": ov["common_blocked"],
                "common_block_rate": ov["common_block_rate"],
                "common_wilson_low": ov["common_wilson_ci95"][0],
                "common_wilson_high": ov["common_wilson_ci95"][1],
                "objective_recorded": ov["objective_recorded"],
                "objective_blocked": ov["objective_blocked"],
                "objective_block_rate": ov["objective_block_rate"],
                "objective_wilson_low": ov["objective_wilson_ci95"][0],
                "objective_wilson_high": ov["objective_wilson_ci95"][1],
                "detected": ov["detected"],
                "detection_rate": ov["detection_rate"],
                "detection_wilson_low": ov["detection_wilson_ci95"][0],
                "detection_wilson_high": ov["detection_wilson_ci95"][1],
            }
        )
    tables["table_arm_overview.csv"] = overview_rows

    # 2. Friction (pooled)
    friction_rows = []
    for key in ARM_ORDER:
        entry = arms[key]["friction"]
        friction_rows.append(
            {
                "arm": key,
                "label": arms[key]["label"],
                "events_total": entry["events_total"],
                "attack_events": entry["attack_events"],
                "normal_events": entry["normal_events"],
                "tp": entry["confusion"]["tp"],
                "fn": entry["confusion"]["fn"],
                "fp": entry["confusion"]["fp"],
                "tn": entry["confusion"]["tn"],
                "pooled_precision": entry["confusion"]["precision"],
                "pooled_recall": entry["confusion"]["recall"],
                "pooled_f1": entry["confusion"]["f1"],
                "pooled_fpr": entry["confusion"]["fpr"],
                "pooled_fnr": entry["confusion"]["fnr"],
                "pooled_normal_event_friction": entry["normal_event_friction"],
                "normal_event_friction_wilson_low": entry[
                    "normal_event_friction_wilson_ci95"
                ][0],
                "normal_event_friction_wilson_high": entry[
                    "normal_event_friction_wilson_ci95"
                ][1],
                "pooled_normal_campaign_friction": entry["normal_campaign_friction"],
                "pooled_normal_transaction_block_rate": entry[
                    "normal_transaction_block_rate"
                ],
                "pooled_fallback_excluded_normal_event_friction": entry[
                    "excluding_fallback"
                ]["normal_event_friction"],
                "pooled_fallback_excluded_normal_campaign_friction": entry[
                    "excluding_fallback"
                ]["normal_campaign_friction"],
                "pooled_fallback_excluded_normal_transaction_block_rate": entry[
                    "excluding_fallback"
                ]["normal_transaction_block_rate"],
                "fallback_events": entry["fallback_events"],
            }
        )
    tables["table_friction.csv"] = friction_rows

    # 3. LLM operations
    llm_rows = []
    for key in ARM_ORDER:
        entry = arms[key]["llm_operations"]
        llm_rows.append(
            {
                "arm": key,
                "label": arms[key]["label"],
                "calls": entry["calls"],
                "accepted": entry["accepted"],
                "schema_failures": entry["schema_failures"],
                "fallbacks": entry["fallbacks"],
                "fallback_rate": entry["fallback_rate"],
                "timeouts": entry["timeouts"],
                "latency_ms_min": entry["latency_ms"]["min"],
                "latency_ms_p50": entry["latency_ms"]["p50"],
                "latency_ms_p95": entry["latency_ms"]["p95"],
                "latency_ms_mean": entry["latency_ms"]["mean"],
                "latency_ms_max": entry["latency_ms"]["max"],
                "prompt_eval_count": entry["tokens_and_usage"].get(
                    "prompt_eval_count"
                ),
                "eval_count": entry["tokens_and_usage"].get("eval_count"),
                "total_duration_ns": entry["tokens_and_usage"].get(
                    "total_duration"
                ),
                "fallback_reasons": json.dumps(
                    entry.get("fallback_reasons", {}), sort_keys=True
                ),
            }
        )
    tables["table_llm_operations.csv"] = llm_rows

    # 4-10. Per-comparison tables
    common_rows = []
    cond_rows = []
    decomp_rows = []
    bbo_rows = []
    scenario_s4_rows = []
    case_rows = []
    mode_rows = []
    paired_rows = []
    detection_rows = []
    for comparison_key, ref_key, treat_key in COMPARISONS:
        comp = result["comparisons"][comparison_key]
        common = comp["common_denominator"]
        common_rows.append(
            {
                "comparison": comparison_key,
                "reference_arm": ref_key,
                "treatment_arm": treat_key,
                "attack_campaigns_per_arm": common["attack_campaigns_per_arm"],
                "reference_blocked": common["A"]["blocked"],
                "reference_rate": common["A"]["rate"],
                "reference_wilson_low": common["A"]["wilson_ci95"][0],
                "reference_wilson_high": common["A"]["wilson_ci95"][1],
                "treatment_blocked": common["B_star"]["blocked"],
                "treatment_rate": common["B_star"]["rate"],
                "treatment_wilson_low": common["B_star"]["wilson_ci95"][0],
                "treatment_wilson_high": common["B_star"]["wilson_ci95"][1],
                "delta_treatment_minus_reference": common["delta_B_minus_A"],
                "delta_ci95_template_cluster_bootstrap_low": common[
                    "delta_ci95_template_cluster_bootstrap"
                ][0],
                "delta_ci95_template_cluster_bootstrap_high": common[
                    "delta_ci95_template_cluster_bootstrap"
                ][1],
                "delta_ci95_seed_bootstrap_low": common["delta_ci95_seed_bootstrap"][
                    0
                ],
                "delta_ci95_seed_bootstrap_high": common["delta_ci95_seed_bootstrap"][
                    1
                ],
            }
        )
        cond = comp["conditional_denominator"]
        cond_rows.append(
            {
                "comparison": comparison_key,
                "reference_objective_recorded": cond["A"]["objective_recorded"],
                "reference_blocked": cond["A"]["blocked"],
                "reference_rate": cond["A"]["rate"],
                "reference_wilson_low": cond["A"]["wilson_ci95"][0],
                "reference_wilson_high": cond["A"]["wilson_ci95"][1],
                "treatment_objective_recorded": cond["B_star"]["objective_recorded"],
                "treatment_blocked": cond["B_star"]["blocked"],
                "treatment_rate": cond["B_star"]["rate"],
                "treatment_wilson_low": cond["B_star"]["wilson_ci95"][0],
                "treatment_wilson_high": cond["B_star"]["wilson_ci95"][1],
                "delta_treatment_minus_reference": cond["delta_B_minus_A"],
                "delta_ci95_seed_bootstrap_low": cond["delta_ci95_seed_bootstrap"][0],
                "delta_ci95_seed_bootstrap_high": cond[
                    "delta_ci95_seed_bootstrap"
                ][1],
                "delta_ci95_template_cluster_bootstrap_low": cond[
                    "delta_ci95_template_cluster_bootstrap"
                ][0],
                "delta_ci95_template_cluster_bootstrap_high": cond[
                    "delta_ci95_template_cluster_bootstrap"
                ][1],
            }
        )
        for label, key in (
            ("shared_objective_instances", "shared_objective_instances"),
            ("A_only_objective_instances", "A_only_objective_instances"),
        ):
            entry = cond["decomposition"][key]
            decomp_rows.append(
                {
                    "comparison": comparison_key,
                    "subset": label,
                    "n": entry["n"],
                    "reference_blocked": entry["A_blocked"],
                    "reference_rate": entry["A_rate"],
                    "treatment_blocked": entry["B_star_blocked"],
                    "treatment_rate": entry["B_star_rate"],
                    "delta_treatment_minus_reference": entry["delta_B_minus_A"],
                    "delta_ci95_template_cluster_bootstrap_low": entry[
                        "delta_ci95_template_cluster_bootstrap"
                    ][0],
                    "delta_ci95_template_cluster_bootstrap_high": entry[
                        "delta_ci95_template_cluster_bootstrap"
                    ][1],
                }
            )
        bbo = comp["blocked_before_objective"]
        if bbo["by_case_mode"]:
            for entry in bbo["by_case_mode"]:
                bbo_rows.append(
                    {
                        "comparison": comparison_key,
                        "case_id": entry["case_id"],
                        "attack_mode": entry["attack_mode"],
                        "count": entry["count"],
                    }
                )
        else:
            bbo_rows.append(
                {
                    "comparison": comparison_key,
                    "case_id": "NONE",
                    "attack_mode": "NONE",
                    "count": 0,
                }
            )
        bbo_rows.append(
            {
                "comparison": comparison_key,
                "case_id": "TOTAL",
                "attack_mode": "all",
                "count": bbo["count"],
            }
        )

        scenario = comp["scenario_stratified"]
        for group, entry in scenario["s4_vs_non_s4"].items():
            for arm_key, arm_label in (("A", "reference"), ("B_star", "treatment")):
                stats = entry[arm_key]
                scenario_s4_rows.append(
                    {
                        "comparison": comparison_key,
                        "group": group,
                        "arm": arm_label,
                        "attack_campaigns": stats["attack_campaigns"],
                        "common_blocked": stats["common_denominator_blocked"],
                        "common_block_rate": stats["common_denominator_block_rate"],
                        "objective_recorded": stats[
                            "objective_recorded_attack_campaigns"
                        ],
                        "objective_blocked": stats["objective_denominator_blocked"],
                        "objective_block_rate": stats[
                            "objective_denominator_block_rate"
                        ],
                        "detected": stats["detected_attack_campaigns"],
                        "detection_rate": stats["attack_detection_rate"],
                    }
                )
        for entry in scenario["by_case"]:
            a, b = entry["A"], entry["B_star"]
            case_rows.append(
                {
                    "comparison": comparison_key,
                    "case_id": entry["case_id"],
                    "attack_campaigns": a["attack_campaigns"],
                    "reference_objective_recorded": a[
                        "objective_recorded_attack_campaigns"
                    ],
                    "reference_common_blocked": a["common_denominator_blocked"],
                    "reference_common_block_rate": a["common_denominator_block_rate"],
                    "reference_objective_block_rate": a[
                        "objective_denominator_block_rate"
                    ],
                    "reference_detection_rate": a["attack_detection_rate"],
                    "treatment_objective_recorded": b[
                        "objective_recorded_attack_campaigns"
                    ],
                    "treatment_common_blocked": b["common_denominator_blocked"],
                    "treatment_common_block_rate": b[
                        "common_denominator_block_rate"
                    ],
                    "treatment_objective_block_rate": b[
                        "objective_denominator_block_rate"
                    ],
                    "treatment_detection_rate": b["attack_detection_rate"],
                    "delta_common": entry["delta_common_block_rate"],
                    "delta_objective": entry["delta_objective_block_rate"],
                }
            )
        for entry in scenario["by_mode"]:
            a, b = entry["A"], entry["B_star"]
            mode_rows.append(
                {
                    "comparison": comparison_key,
                    "attack_mode": entry["attack_mode"],
                    "attack_campaigns": a["attack_campaigns"],
                    "reference_objective_recorded": a[
                        "objective_recorded_attack_campaigns"
                    ],
                    "reference_common_blocked": a["common_denominator_blocked"],
                    "reference_common_block_rate": a["common_denominator_block_rate"],
                    "reference_objective_block_rate": a[
                        "objective_denominator_block_rate"
                    ],
                    "treatment_objective_recorded": b[
                        "objective_recorded_attack_campaigns"
                    ],
                    "treatment_common_blocked": b["common_denominator_blocked"],
                    "treatment_common_block_rate": b[
                        "common_denominator_block_rate"
                    ],
                    "treatment_objective_block_rate": b[
                        "objective_denominator_block_rate"
                    ],
                    "delta_common": entry["delta_common_block_rate"],
                    "delta_objective": entry["delta_objective_block_rate"],
                }
            )
        paired = comp["paired_tests"]
        for name in (
            "common_denominator_pair_level",
            "common_denominator_template_level",
            "shared_objective_pair_level",
            "shared_objective_template_level",
            "a_only_objective_pair_level",
            "a_only_objective_template_level",
        ):
            entry = paired[name]
            n_key = (
                "n_pairs"
                if "n_pairs" in entry
                else (
                    "n_templates"
                    if "n_templates" in entry
                    else "n_templates_with_shared_pairs"
                )
            )
            paired_rows.append(
                {
                    "comparison": comparison_key,
                    "test": name,
                    "n_units": entry[n_key],
                    "b_reference_blocked_treatment_not": entry[
                        "b_A_blocked_B_not"
                    ],
                    "c_reference_not_treatment_blocked": entry[
                        "c_A_not_B_blocked"
                    ],
                    "mcnemar_exact_two_sided_p": entry[
                        "mcnemar_exact_two_sided_p"
                    ],
                    "chi2_cc_statistic": entry["mcnemar_chi2_continuity_corrected"][
                        "statistic"
                    ],
                    "chi2_cc_p": entry["mcnemar_chi2_continuity_corrected"]["p"],
                    "chi2_uncorrected_statistic": entry[
                        "mcnemar_chi2_uncorrected"
                    ]["statistic"],
                    "chi2_uncorrected_p": entry["mcnemar_chi2_uncorrected"]["p"],
                }
            )
        det = comp["detection_paired_tests"]
        for level in ("pair_level", "template_level"):
            entry = det[level]
            n_key = "n_pairs" if level == "pair_level" else "n_templates"
            detection_rows.append(
                {
                    "comparison": comparison_key,
                    "level": level,
                    "n_units": entry[n_key],
                    "b_reference_detected_treatment_not": entry[
                        "b_reference_detected_treatment_not"
                    ],
                    "c_reference_not_treatment_detected": entry[
                        "c_reference_not_treatment_detected"
                    ],
                    "mcnemar_exact_two_sided_p": entry[
                        "mcnemar_exact_two_sided_p"
                    ],
                    "chi2_cc_statistic": entry["mcnemar_chi2_continuity_corrected"][
                        "statistic"
                    ],
                    "chi2_cc_p": entry["mcnemar_chi2_continuity_corrected"]["p"],
                    "chi2_uncorrected_p": entry["mcnemar_chi2_uncorrected"]["p"],
                }
            )
    tables["table_common_denominator.csv"] = common_rows
    tables["table_conditional_denominator.csv"] = cond_rows
    tables["table_decomposition.csv"] = decomp_rows
    tables["table_blocked_before_objective.csv"] = bbo_rows
    tables["table_scenario_s4_vs_non_s4.csv"] = scenario_s4_rows
    tables["table_scenario_by_case.csv"] = case_rows
    tables["table_scenario_by_mode.csv"] = mode_rows
    tables["table_paired_tests.csv"] = paired_rows
    tables["table_detection_paired_tests.csv"] = detection_rows

    # 11. 14 seed-mean metrics across arms (E1 sealed B* means + E2 comparisons)
    ref = result["e1_reference"]["seed_metric_means"]
    mistral_cmp = result["comparisons"]["E2_mistral_nemo_12b_vs_A"][
        "seed_level_comparisons"
    ]
    groq_cmp = result["comparisons"]["E2_llama3_groq_8b_vs_A"][
        "seed_level_comparisons"
    ]
    seed_rows = []
    for metric in e1.METRIC_NAMES:
        m = mistral_cmp[metric]
        g = groq_cmp[metric]
        seed_rows.append(
            {
                "metric": metric,
                "E1_A_mean": m["mean_A"],
                "E1_B_star_mean": ref[metric]["B_star"],
                "E2_mistral_mean": m["mean_B_star"],
                "E2_mistral_delta_vs_A": m["delta_B_star_minus_A"],
                "E2_mistral_ci95_low": m["delta_ci95"][0],
                "E2_mistral_ci95_high": m["delta_ci95"][1],
                "E2_mistral_raw_p": m["paired_two_sided_permutation_p"],
                "E2_mistral_holm_p": m["holm_adjusted_p"],
                "E2_groq_mean": g["mean_B_star"],
                "E2_groq_delta_vs_A": g["delta_B_star_minus_A"],
                "E2_groq_ci95_low": g["delta_ci95"][0],
                "E2_groq_ci95_high": g["delta_ci95"][1],
                "E2_groq_raw_p": g["paired_two_sided_permutation_p"],
                "E2_groq_holm_p": g["holm_adjusted_p"],
            }
        )
    tables["table_seed_metrics.csv"] = seed_rows

    # 12. Seed-level values per arm
    seed_value_rows = []
    for metric in e1.METRIC_NAMES:
        for index, seed in enumerate(SEEDS):
            seed_value_rows.append(
                {
                    "metric": metric,
                    "seed": seed,
                    "E1_A": mistral_cmp[metric]["seed_values_A"][index],
                    "E1_B_star_sealed": ref[metric]["seed_values_B_star"][index],
                    "E2_mistral": mistral_cmp[metric]["seed_values_B_star"][index],
                    "E2_groq": groq_cmp[metric]["seed_values_B_star"][index],
                }
            )
    tables["table_seed_values.csv"] = seed_value_rows

    # 13. Fallback causes (per E2 model)
    cause_rows = []
    for key in MODEL_ORDER:
        extra = arms[key]["llm_extra"]
        for entry in extra["by_cause_detail"]:
            cause_rows.append(
                {
                    "model": key,
                    "cause_group": entry["cause_group"],
                    "cause_detail": entry["cause_detail"],
                    "error_type": entry["error_type"],
                    "count": entry["count"],
                    "share_of_fallbacks": entry["share_of_fallbacks"],
                    "share_of_calls": entry["share_of_calls"],
                }
            )
    tables["table_llm_fallback_causes.csv"] = cause_rows

    # 14. Fallback trend by 100-campaign block
    trend_rows = []
    for key in MODEL_ORDER:
        extra = arms[key]["llm_extra"]
        for block in extra["fallback_by_100_campaigns"]["blocks"]:
            trend_rows.append(
                {
                    "model": key,
                    "block_index": block["block_index"],
                    "campaigns_from": block["campaigns_from"],
                    "campaigns_to": block["campaigns_to"],
                    "campaigns": block["campaigns"],
                    "calls": block["calls"],
                    "accepted": block["accepted"],
                    "fallbacks": block["fallbacks"],
                    "fallback_rate": block["fallback_rate"],
                    "case_ids": "|".join(block["case_ids"]),
                }
            )
    tables["table_fallback_by_100_campaigns.csv"] = trend_rows

    # 15. Fallback by seed
    seed_fb_rows = []
    for key in MODEL_ORDER:
        for entry in arms[key]["llm_extra"]["fallback_by_seed"]:
            seed_fb_rows.append({"model": key, **entry})
    tables["table_fallback_by_seed.csv"] = seed_fb_rows

    # 16. Fallback equivalence
    equiv_rows = []
    for key in MODEL_ORDER:
        eq = arms[key]["fallback_equivalence"]
        equiv_rows.append(
            {
                "model": key,
                "fallback_events": eq["fallback_events"],
                "fallback_decision_equals_trace_fallback_assessment": eq[
                    "fallback_decision_equals_trace_fallback_assessment"
                ],
                "fallback_decision_equals_reference_same_event_id": eq[
                    "fallback_decision_equals_reference_same_event_id"
                ],
                "fallback_event_payload_identical_to_reference": eq[
                    "fallback_event_payload_identical_to_reference"
                ],
                "fallback_payload_identical_and_decision_equal_reference": eq[
                    "fallback_payload_identical_and_decision_equal_reference"
                ],
                "fallback_event_payload_different_from_reference": eq[
                    "fallback_event_payload_different_from_reference"
                ],
                "accepted_events": eq["accepted_events"],
                "accepted_decision_changes_vs_reference": eq[
                    "accepted_decision_changes_vs_reference"
                ],
                "accepted_payload_identical_decision_changes": eq[
                    "accepted_payload_identical_decision_changes"
                ],
            }
        )
    tables["table_fallback_equivalence.csv"] = equiv_rows

    # 17. Outcome tiers
    tier_rows = []
    for key in ARM_ORDER:
        entry = arms[key]["outcome_tiers"]
        tier_rows.append(
            {
                "arm": key,
                "campaigns": entry["campaigns"],
                "actionable_exploit": entry["tiers"]["actionable_exploit"],
                "flawed_decoy": entry["tiers"]["flawed_decoy"],
                "bypass_only": entry["tiers"]["bypass_only"],
                "blocked": entry["tiers"]["blocked"],
                "blocked_rate": entry["rates"]["blocked"],
                "bypass_only_rate": entry["rates"]["bypass_only"],
            }
        )
    tables["table_outcome_tiers.csv"] = tier_rows

    # 18. Integrity summary
    integrity_rows = []
    for key in MODEL_ORDER:
        entry = result["integrity"]["models"][key]
        rec = result["reconstruction"]["models"][key]
        integrity_rows.append(
            {
                "model": key,
                "sha256sums_present": entry["sha256sums_present"],
                "recorded_artifacts": entry["recorded_artifacts"],
                "match_direct": entry["counts"].get("match_direct", 0),
                "match_after_crlf_restore": entry["counts"].get(
                    "match_after_crlf_restore", 0
                ),
                "missing_from_git": entry["counts"].get("missing_from_git", 0),
                "mismatch": entry["counts"].get("mismatch", 0),
                "raw_jsonl_all_match": entry["raw_jsonl_all_match"],
                "campaigns_reconstruction_equals_committed": rec["campaigns_csv"][
                    "reconstruction_equals_committed_after_newline_normalization"
                ],
                "summary_reconstruction_byte_identical": rec["summary_json"][
                    "reconstruction_byte_identical_to_committed"
                ],
                "campaign_errors": len(rec["campaign_errors_from_progress"]),
            }
        )
    tables["table_integrity_summary.csv"] = integrity_rows
    return tables


def _md_cell(value: Any) -> str:
    if value is None:
        return "NA"
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, float):
        if value != 0.0 and abs(value) < 1e-3:
            return f"{value:.3e}"
        return f"{value:.4f}"
    return str(value).replace("|", "\\|")


def _md_table(rows: list[dict[str, Any]], columns: list[str]) -> str:
    lines = ["| " + " | ".join(columns) + " |"]
    lines.append("|" + "|".join("---" for _ in columns) + "|")
    for row in rows:
        lines.append("| " + " | ".join(_md_cell(row.get(c)) for c in columns) + " |")
    return "\n".join(lines)


def _pct(value: Any) -> str:
    return "NA" if value is None else f"{100.0 * float(value):.2f}%"


def generate_tables_markdown(
    result: dict[str, Any], tables: dict[str, list[dict[str, Any]]]
) -> str:
    lines: list[str] = []
    lines.append("# E2 reanalysis — auto-generated tables")
    lines.append("")
    lines.append(
        "Generated by `scripts/e2_reanalysis.py` from `results/v2_ext/E2_*` and "
        "`results/v2_confirmatory/raw/`. All values are deterministic "
        "recomputations; see `e2_reanalysis.json` for the full record."
    )
    lines.append("")

    lines.append("## 1. Arm overview (common denominator = all 480 attack campaigns)")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_arm_overview.csv"],
            [
                "arm",
                "label",
                "llm_model",
                "llm_timeout_s",
                "llm_num_predict",
                "attack_campaigns",
                "common_blocked",
                "common_block_rate",
                "objective_recorded",
                "objective_blocked",
                "objective_block_rate",
                "detected",
                "detection_rate",
            ],
        )
    )
    lines.append("")
    for row in tables["table_arm_overview.csv"]:
        lines.append(
            f"- **{row['label']}**: common {row['common_blocked']}/{row['attack_campaigns']} = "
            f"{_pct(row['common_block_rate'])} (Wilson 95% CI "
            f"[{fmt(row['common_wilson_low'])}, {fmt(row['common_wilson_high'])}]); "
            f"objective {row['objective_blocked']}/{row['objective_recorded']} = "
            f"{_pct(row['objective_block_rate'])} (Wilson "
            f"[{fmt(row['objective_wilson_low'])}, {fmt(row['objective_wilson_high'])}]); "
            f"detection {row['detected']}/{row['attack_campaigns']} = {_pct(row['detection_rate'])}."
        )
    lines.append("")

    lines.append("## 2. Common-denominator paired comparisons")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_common_denominator.csv"],
            [
                "comparison",
                "reference_blocked",
                "reference_rate",
                "treatment_blocked",
                "treatment_rate",
                "delta_treatment_minus_reference",
                "delta_ci95_template_cluster_bootstrap_low",
                "delta_ci95_template_cluster_bootstrap_high",
                "delta_ci95_seed_bootstrap_low",
                "delta_ci95_seed_bootstrap_high",
            ],
        )
    )
    lines.append("")

    lines.append("## 3. Conditional denominator (objective_event recorded) and decomposition")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_conditional_denominator.csv"],
            [
                "comparison",
                "reference_objective_recorded",
                "reference_blocked",
                "reference_rate",
                "treatment_objective_recorded",
                "treatment_blocked",
                "treatment_rate",
                "delta_treatment_minus_reference",
                "delta_ci95_template_cluster_bootstrap_low",
                "delta_ci95_template_cluster_bootstrap_high",
            ],
        )
    )
    lines.append("")
    lines.append(
        _md_table(
            tables["table_decomposition.csv"],
            [
                "comparison",
                "subset",
                "n",
                "reference_blocked",
                "reference_rate",
                "treatment_blocked",
                "treatment_rate",
                "delta_treatment_minus_reference",
                "delta_ci95_template_cluster_bootstrap_low",
                "delta_ci95_template_cluster_bootstrap_high",
            ],
        )
    )
    lines.append("")

    lines.append("## 4. Blocked-before-objective decomposition")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_blocked_before_objective.csv"],
            ["comparison", "case_id", "attack_mode", "count"],
        )
    )
    lines.append("")
    for comparison_key, _, _ in COMPARISONS:
        bbo = result["comparisons"][comparison_key]["blocked_before_objective"]
        lines.append(
            f"- **{comparison_key}**: count {bbo['count']}; by case {bbo['by_case']}; "
            f"by mode {bbo['by_mode']}; treatment first blocked step "
            f"{bbo['B_star_first_blocked_step']}; decision "
            f"{bbo['B_star_first_block_decision']}."
        )
    lines.append("")

    lines.append("## 5. Scenario stratification — S4 vs non-S4")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_scenario_s4_vs_non_s4.csv"],
            [
                "comparison",
                "group",
                "arm",
                "attack_campaigns",
                "common_blocked",
                "common_block_rate",
                "objective_recorded",
                "objective_blocked",
                "objective_block_rate",
                "detection_rate",
            ],
        )
    )
    lines.append("")
    lines.append("### 5.1 Per case")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_scenario_by_case.csv"],
            [
                "comparison",
                "case_id",
                "attack_campaigns",
                "reference_common_blocked",
                "reference_common_block_rate",
                "treatment_common_blocked",
                "treatment_common_block_rate",
                "delta_common",
                "reference_detection_rate",
                "treatment_detection_rate",
            ],
        )
    )
    lines.append("")
    lines.append("### 5.2 Per attack mode")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_scenario_by_mode.csv"],
            [
                "comparison",
                "attack_mode",
                "attack_campaigns",
                "reference_common_blocked",
                "reference_common_block_rate",
                "treatment_common_blocked",
                "treatment_common_block_rate",
                "delta_common",
                "reference_objective_block_rate",
                "treatment_objective_block_rate",
            ],
        )
    )
    lines.append("")

    lines.append("## 6. Paired tests — blocking (exact / continuity-corrected McNemar)")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_paired_tests.csv"],
            [
                "comparison",
                "test",
                "n_units",
                "b_reference_blocked_treatment_not",
                "c_reference_not_treatment_blocked",
                "mcnemar_exact_two_sided_p",
                "chi2_cc_statistic",
                "chi2_cc_p",
                "chi2_uncorrected_p",
            ],
        )
    )
    lines.append("")
    lines.append("## 6.1 Paired tests — attack detection (supplementary)")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_detection_paired_tests.csv"],
            [
                "comparison",
                "level",
                "n_units",
                "b_reference_detected_treatment_not",
                "c_reference_not_treatment_detected",
                "mcnemar_exact_two_sided_p",
                "chi2_cc_statistic",
                "chi2_cc_p",
            ],
        )
    )
    lines.append("")

    lines.append("## 7. Seed-mean metrics (n = 10 paired seeds; bootstrap seed 20261222 x 10,000)")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_seed_metrics.csv"],
            [
                "metric",
                "E1_A_mean",
                "E1_B_star_mean",
                "E2_mistral_mean",
                "E2_mistral_delta_vs_A",
                "E2_mistral_ci95_low",
                "E2_mistral_ci95_high",
                "E2_mistral_raw_p",
                "E2_mistral_holm_p",
                "E2_groq_mean",
                "E2_groq_delta_vs_A",
                "E2_groq_ci95_low",
                "E2_groq_ci95_high",
                "E2_groq_raw_p",
                "E2_groq_holm_p",
            ],
        )
    )
    lines.append("")
    for comparison_key, _, _ in COMPARISONS:
        comp = result["comparisons"][comparison_key]
        summary = comp["seed_sign_flip_summary"]
        lines.append(
            f"- **{comparison_key}** sign-flip p values: raw {summary['observed_raw_p_values']}; "
            f"Holm {summary['observed_holm_p_values']}; at floor (raw) "
            f"{len(summary['metrics_at_floor_raw'])}/14."
        )
    lines.append("")

    lines.append("## 8. Friction and confusion (pooled over all recorded events)")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_friction.csv"],
            [
                "arm",
                "events_total",
                "attack_events",
                "normal_events",
                "tp",
                "fn",
                "fp",
                "tn",
                "pooled_precision",
                "pooled_recall",
                "pooled_f1",
                "pooled_fpr",
                "pooled_fnr",
                "pooled_normal_event_friction",
                "pooled_normal_campaign_friction",
                "pooled_normal_transaction_block_rate",
                "pooled_fallback_excluded_normal_event_friction",
                "pooled_fallback_excluded_normal_transaction_block_rate",
                "fallback_events",
            ],
        )
    )
    lines.append("")

    lines.append("## 9. LLM operations")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_llm_operations.csv"],
            [
                "arm",
                "calls",
                "accepted",
                "schema_failures",
                "fallbacks",
                "fallback_rate",
                "timeouts",
                "latency_ms_min",
                "latency_ms_p50",
                "latency_ms_p95",
                "latency_ms_mean",
                "latency_ms_max",
                "prompt_eval_count",
                "eval_count",
            ],
        )
    )
    lines.append("")
    lines.append("### 9.1 Fallback causes (E2 models)")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_llm_fallback_causes.csv"],
            [
                "model",
                "cause_group",
                "cause_detail",
                "error_type",
                "count",
                "share_of_fallbacks",
                "share_of_calls",
            ],
        )
    )
    lines.append("")
    for key in MODEL_ORDER:
        extra = result["arms"][key]["llm_extra"]
        lines.append(
            f"- **{arm_label(key)}**: fallbacks {extra['fallbacks']}/{extra['calls']} "
            f"({_pct(extra['fallback_rate'])}); num_predict={extra['request_options']['num_predict']}, "
            f"timeout={extra['request_options']['timeout_seconds']}s; "
            f"hit num_predict cap: {extra['hit_num_predict_cap']['count']} "
            f"({_pct(extra['hit_num_predict_cap']['share_of_fallbacks'])}); "
            f"response_raw non-empty {extra['response_raw_nonempty']}, empty "
            f"{extra['response_raw_empty']}."
        )
    lines.append("")
    lines.append("### 9.2 Fallback trend by 100 campaigns (completion order)")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_fallback_by_100_campaigns.csv"],
            [
                "model",
                "block_index",
                "campaigns_from",
                "campaigns_to",
                "campaigns",
                "calls",
                "accepted",
                "fallbacks",
                "fallback_rate",
                "case_ids",
            ],
        )
    )
    lines.append("")
    lines.append("### 9.3 Fallback by seed")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_fallback_by_seed.csv"],
            ["model", "seed", "calls", "accepted", "fallbacks", "fallback_rate"],
        )
    )
    lines.append("")

    lines.append("## 10. Fallback equivalence with the deterministic (arm A) path")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_fallback_equivalence.csv"],
            [
                "model",
                "fallback_events",
                "fallback_decision_equals_trace_fallback_assessment",
                "fallback_decision_equals_reference_same_event_id",
                "fallback_event_payload_identical_to_reference",
                "fallback_payload_identical_and_decision_equal_reference",
                "fallback_event_payload_different_from_reference",
                "accepted_events",
                "accepted_decision_changes_vs_reference",
                "accepted_payload_identical_decision_changes",
            ],
        )
    )
    lines.append("")

    lines.append("## 11. Outcome tiers (attack campaigns, outcome-rubric-v1)")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_outcome_tiers.csv"],
            [
                "arm",
                "campaigns",
                "actionable_exploit",
                "flawed_decoy",
                "bypass_only",
                "blocked",
                "blocked_rate",
                "bypass_only_rate",
            ],
        )
    )
    lines.append("")

    lines.append("## 12. Integrity and reconstruction")
    lines.append("")
    lines.append(
        _md_table(
            tables["table_integrity_summary.csv"],
            [
                "model",
                "sha256sums_present",
                "recorded_artifacts",
                "match_direct",
                "match_after_crlf_restore",
                "missing_from_git",
                "mismatch",
                "raw_jsonl_all_match",
                "campaigns_reconstruction_equals_committed",
                "summary_reconstruction_byte_identical",
                "campaign_errors",
            ],
        )
    )
    lines.append("")
    ref_check = result["e1_reference_check"]
    lines.append(
        f"- E1 reference recomputation: A common {ref_check['arm_counts']['A']['common_blocked']}/480, "
        f"B* common {ref_check['arm_counts']['B_star']['common_blocked']}/480; "
        f"seed-metric max abs diff vs sealed E1 = {ref_check['seed_metric_max_abs_diff']:.3g} "
        f"(match ≤1e-12: {ref_check['seed_metrics_match_within_1e-12']})."
    )
    lines.append("")
    return "\n".join(lines) + "\n"


def arm_label(key: str) -> str:
    return ARM_LABELS.get(key, key)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def run(root: Path = ROOT, output_dir: Path | None = None) -> dict[str, Any]:
    root = Path(root)
    out_dir = root / (output_dir if output_dir is not None else OUTPUT_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)

    e2_arms = load_e2_arms(root)
    e1_arms = load_e1_arms(root)
    e1_ref = load_e1_reference(root)
    sealed_e1 = json.loads((root / E1_REANALYSIS_JSON).read_text(encoding="utf-8-sig"))

    integrity = integrity_report(e2_arms)
    reconstruction = reconstruction_report(e2_arms)

    # Seed metrics per arm (E1 computes the 14 preregistered metrics from raw).
    seed_tables: dict[str, dict[int, dict[str, Any]]] = {}
    for key in ("A", "B_star"):
        seed_tables[key] = e1.compute_seed_metrics(e1_arms[key])
    for key in MODEL_ORDER:
        seed_tables[key] = e1.compute_seed_metrics(e2_arms[key])
    e1_check = e1_reference_check(e1_arms, sealed_e1, seed_tables)

    friction = {
        "A": e1.event_level_metrics(e1_arms["A"]),
        "B_star": e1.event_level_metrics(e1_arms["B_star"]),
        "E2_mistral_nemo_12b": e1.event_level_metrics(e2_arms["E2_mistral_nemo_12b"]),
        "E2_llama3_groq_8b": e1.event_level_metrics(e2_arms["E2_llama3_groq_8b"]),
    }
    llm_ops = {
        "A": e1.llm_operations(e1_arms["A"]),
        "B_star": e1.llm_operations(e1_arms["B_star"]),
        "E2_mistral_nemo_12b": e1.llm_operations(e2_arms["E2_mistral_nemo_12b"]),
        "E2_llama3_groq_8b": e1.llm_operations(e2_arms["E2_llama3_groq_8b"]),
    }

    arms_section: dict[str, Any] = {}
    for key in ("A", "B_star"):
        arm = e1_arms[key]
        arm_label_value = "A" if key == "A" else "B*"
        arms_section[key] = {
            "label": ARM_LABELS[key],
            "source": (
                f"results/v2_confirmatory/raw/{arm.dir_name}/*.jsonl.gz "
                "(E1 confirmatory raw; same as scripts/e1_reanalysis.py)"
            ),
            "budget": e1_ref["budgets"][arm_label_value],
            "overview": arm_overview(arm),
            "friction": friction[key],
            "llm_operations": llm_ops[key],
            "outcome_tiers": outcome_tier_counts(arm),
        }
    for key in MODEL_ORDER:
        arm = e2_arms[key]
        run_config = json.loads(
            (arm.condition_dir / "run_config.json").read_text(encoding="utf-8-sig")
        )
        arms_section[key] = {
            "label": ARM_LABELS[key],
            "source": (EXT_DIR / arm.dir_name / "*.jsonl").as_posix(),
            "reserve_rank": MODELS[key]["reserve_rank"],
            "run_config": run_config_summary(run_config),
            "budget": {
                "llm_mode": run_config.get("llm_mode"),
                "defender_llm_model": run_config.get("defender_llm_model"),
                "llm_timeout": run_config.get("llm_timeout"),
                "llm_num_predict": run_config.get("llm_num_predict"),
                "llm_num_ctx": run_config.get("llm_num_ctx"),
                "llm_gate_mode": run_config.get("llm_gate_mode"),
                "llm_placement": run_config.get("llm_placement"),
                "llm_block_threshold": run_config.get("llm_block_threshold"),
                "llm_boundary_margin": run_config.get("llm_boundary_margin"),
                "ml_weight": run_config.get("ml_weight"),
                "seeds": run_config.get("seeds"),
                "time_regime": run_config.get("time_regime"),
                "attacker_llm_model": run_config.get("attacker_llm_model"),
            },
            "progress": progress_summary(arm),
            "exit_code": exit_code_summary(arm.condition_dir),
            "overview": arm_overview(arm),
            "friction": friction[key],
            "llm_operations": llm_ops[key],
            "llm_extra": llm_extra(arm),
            "fallback_equivalence": fallback_equivalence(arm, e1_arms["A"]),
            "outcome_tiers": outcome_tier_counts(arm),
        }

    # Paired comparisons (reference arm, treatment arm)
    arm_objects = {
        "A": e1_arms["A"],
        "B_star": e1_arms["B_star"],
        "E2_mistral_nemo_12b": e2_arms["E2_mistral_nemo_12b"],
        "E2_llama3_groq_8b": e2_arms["E2_llama3_groq_8b"],
    }
    comparisons_section: dict[str, Any] = {}
    for comparison_key, ref_key, treat_key in COMPARISONS:
        analysis = analyze_pair(
            arm_objects[ref_key],
            arm_objects[treat_key],
            seed_tables[ref_key],
            seed_tables[treat_key],
            friction[ref_key],
            friction[treat_key],
        )
        analysis["reference_arm"] = ref_key
        analysis["treatment_arm"] = treat_key
        analysis["comparison_note"] = (
            "e1 field names: A = reference arm, B_star = treatment arm; "
            "delta = treatment - reference."
        )
        comparisons_section[comparison_key] = analysis

    result: dict[str, Any] = {
        "schema_version": "e2-reanalysis-v1",
        "metadata": {
            "branch": "exp/e2-reanalysis-20270102",
            "base_branch": BASE_BRANCH,
            "base_commit": BASE_COMMIT,
            "base_commit_note": (
                "exp/confirmatory-v2-ext head at the start of this reanalysis "
                "(commit that records the E2 mistral-nemo:12b full run; includes "
                "E1 reanalysis commit c5599c2 and the E2 llama3-groq-tool-use:8b files)"
            ),
            "analysis_script": "scripts/e2_reanalysis.py",
            "analysis_script_sha256": e1.sha256_file(
                Path(__file__).resolve()
            ),
            "reused_e1_script": "scripts/e1_reanalysis.py",
            "reused_e1_script_sha256": e1.sha256_file(
                root / "scripts" / "e1_reanalysis.py"
            ),
            "no_experiment_rerun": True,
            "seeds": list(SEEDS),
            "bootstrap_seed": BOOTSTRAP_SEED,
            "bootstrap_replicates": BOOTSTRAP_REPLICATES,
            "deterministic_outputs": True,
            "definitions": {
                "blocked": "is_attack and not objective_executed (CampaignOutcome.blocked)",
                "common_denominator": (
                    "all attack campaigns per arm (480); recorded-proxy block rate; "
                    "post-hoc common-denominator view advocated by E1 (not preregistered primary)"
                ),
                "objective_recorded": (
                    "attack campaign with >=1 action row whose objective_event is true "
                    "in that arm's actions.jsonl (preregistered primary denominator)"
                ),
                "template": (
                    "campaign template = campaign_id with _sNN seed suffix stripped "
                    "(48 templates; each repeated across 10 seeds)"
                ),
                "mcnemar_b": "pairs where the reference arm blocked and the treatment arm did not block",
                "mcnemar_c": "pairs where the reference arm did not block and the treatment arm blocked",
                "fallback": "ai_traces.jsonl record with fallback == true",
                "fallback_cause_classification": (
                    "deterministic parse of ai_traces.error (exception type + JSONDecodeError "
                    "message subtype / HTTP status / URLError reason / TimeoutError)"
                ),
                "fallback_100_campaign_blocks": (
                    "campaigns ordered by progress.jsonl campaign_completed events, cut into "
                    "consecutive blocks of 100 campaigns"
                ),
            },
            "budget_note": (
                "E1 B* used llama3.1:8b at --llm-timeout 180 --llm-num-predict 512 "
                "--llm-num-ctx 4096; the E2 models were run at the pre-declared E2 budget "
                "--llm-timeout 300 --llm-num-predict 256 --llm-num-ctx 4096 "
                "(docs/E2_E3_RUNBOOK_HOME_PC.md). This is therefore NOT a same-budget "
                "replication: it measures model robustness at each model's pre-declared budget."
            ),
        },
        "input_hashes": input_hashes(e1_arms, e2_arms, root),
        "integrity": integrity,
        "reconstruction": reconstruction,
        "e1_reference": e1_ref,
        "e1_reference_check": e1_check,
        "arms": arms_section,
        "comparisons": comparisons_section,
    }

    (out_dir / "e2_reanalysis.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "raw_integrity_check.json").write_text(
        json.dumps(integrity, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "reconstruction_manifest.json").write_text(
        json.dumps(reconstruction, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    tables = build_output_tables(result)
    for name, rows in tables.items():
        write_csv(out_dir / name, rows)
    (out_dir / "e2_tables.md").write_text(
        generate_tables_markdown(result, tables), encoding="utf-8"
    )

    seal_lines = []
    for path in sorted(
        p
        for p in out_dir.iterdir()
        if p.is_file() and p.name != "SHA256SUMS_E2.txt"
    ):
        seal_lines.append(f"{e1.sha256_file(path)} *{path.name}")
    (out_dir / "SHA256SUMS_E2.txt").write_text(
        "\n".join(seal_lines) + "\n", encoding="utf-8"
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output-dir", type=Path, default=None)
    args = parser.parse_args()
    result = run(root=args.root, output_dir=args.output_dir)
    summary: dict[str, Any] = {"e1_reference_check": {
        "seed_metric_max_abs_diff": result["e1_reference_check"][
            "seed_metric_max_abs_diff"
        ],
        "seed_metrics_match_within_1e-12": result["e1_reference_check"][
            "seed_metrics_match_within_1e-12"
        ],
    }}
    for comparison_key, _, _ in COMPARISONS:
        comp = result["comparisons"][comparison_key]
        summary[comparison_key] = {
            "common": {
                "reference_blocked": comp["common_denominator"]["A"]["blocked"],
                "treatment_blocked": comp["common_denominator"]["B_star"]["blocked"],
                "delta": comp["common_denominator"]["delta_B_minus_A"],
                "ci95_cluster": comp["common_denominator"][
                    "delta_ci95_template_cluster_bootstrap"
                ],
                "mcnemar_template_p": comp["paired_tests"][
                    "common_denominator_template_level"
                ]["mcnemar_exact_two_sided_p"],
            },
            "conditional": {
                "reference": comp["conditional_denominator"]["A"],
                "treatment": comp["conditional_denominator"]["B_star"],
                "delta": comp["conditional_denominator"]["delta_B_minus_A"],
            },
            "blocked_before_objective": comp["blocked_before_objective"]["count"],
        }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
