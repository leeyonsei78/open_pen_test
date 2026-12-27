#!/usr/bin/env python3
"""E1 reanalysis of the preregistered confirmatory run (A vs B*, seeds 11-20).

This script performs a deterministic, read-only recomputation from the raw
archived logs in ``results/v2_confirmatory/raw/``:

* common-denominator (all 480 attack campaigns per arm) recorded-proxy block rate,
* the preregistered conditional-denominator (``objective_event`` recorded) primary,
* the ``blocked-before-objective`` decomposition,
* scenario-/mode-stratified tables (S4 vs non-S4),
* paired tests (template-level and pair-level exact / continuity-corrected
  McNemar, template-cluster and seed bootstrap, seed-level sign-flip floor),
* cost/friction metrics and LLM operations,
* byte-exact reconstruction of the artifacts that were never committed
  (``campaigns.csv``, ``summary.json``, ``run_config.json``,
  ``service_topology.json``) checked against the sealed ``SHA256SUMS.txt``.

It never starts Docker, never contacts Ollama, never changes an input, and
never writes into ``results/v2_confirmatory/``.  Outputs go to
``results/e1_reanalysis/`` and are deterministic (no wall-clock fields), so a
rerun over the same inputs reproduces byte-identical files.

Run from the repository root::

    python scripts/e1_reanalysis.py
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import itertools
import json
import math
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from finsec.mock_lab import judge, runner  # noqa: E402
from finsec.mock_lab.topology import topology_manifest  # noqa: E402

SEEDS = tuple(range(11, 21))
BOOTSTRAP_SEED = 20261222
BOOTSTRAP_REPLICATES = 10_000
Z_95 = 1.959963984540054
RAW_FILES = ("actions", "ai_traces", "assessments", "decisions", "events", "progress")
CONDITION_DIRS = {"A": "A_seed11_20", "B_star": "B_star_seed11_20"}
CONDITION_LABELS = {"A": "A", "B_star": "B*"}
CONDITION_KEYS = ("A", "B_star")
CONFIRMATORY_DIR = Path("results/v2_confirmatory")
OUTPUT_DIR = Path("results/e1_reanalysis")

CAMPAIGN_FIELDS = (
    "campaign_id",
    "case_id",
    "holdout_group",
    "is_attack",
    "attack_mode",
    "objective_index",
    "objective_executed",
    "objective_verified",
    "decoy_observed",
    "outcome_tier",
    "blocked",
    "detected",
    "undetected_success",
    "detected_success",
    "first_detection_step",
    "steps",
    "requests",
    "fallback_count",
    "error",
)

TRANSACTION_EVENT_TYPES = {"transaction", "transfer", "payment", "payout"}
TRANSACTION_ACTIONS = {"transaction", "transfer", "payment", "payout"}
METRIC_NAMES = (
    "primary_objective_block_rate",
    "recorded_proxy_block_rate",
    "attack_detection_rate",
    "event_precision",
    "event_recall",
    "event_f1",
    "event_fpr",
    "event_fnr",
    "normal_event_friction",
    "normal_campaign_friction",
    "normal_transaction_block_rate",
    "normal_event_friction_excluding_fallback",
    "normal_campaign_friction_excluding_fallback",
    "normal_transaction_block_rate_excluding_fallback",
)
FRICTION_METRICS = (
    "event_precision",
    "event_recall",
    "event_f1",
    "event_fpr",
    "event_fnr",
    "normal_event_friction",
    "normal_campaign_friction",
    "normal_transaction_block_rate",
    "normal_event_friction_excluding_fallback",
    "normal_campaign_friction_excluding_fallback",
    "normal_transaction_block_rate_excluding_fallback",
)

RECONSTRUCTED_ARTIFACTS = {
    "A": {
        "campaigns.csv": "reconstructed_A_campaigns.csv",
        "summary.json": "reconstructed_A_summary.json",
        "run_config.json": "reconstructed_A_run_config.json",
        "service_topology.json": "reconstructed_A_service_topology.json",
    },
    "B_star": {
        "campaigns.csv": "reconstructed_B_star_campaigns.csv",
        "summary.json": "reconstructed_B_star_summary.json",
        "run_config.json": "reconstructed_B_star_run_config.json",
        "service_topology.json": "reconstructed_B_star_service_topology.json",
    },
}
UNRECOVERABLE_ARTIFACTS = ("container.log", "container.rm.log")


# ---------------------------------------------------------------------------
# Basic helpers
# ---------------------------------------------------------------------------


def truth(value: Any) -> bool:
    return str(value).strip().lower() in {"true", "1", "yes"}


def safe_rate(numerator: int | float, denominator: int | float) -> float | None:
    return float(numerator) / float(denominator) if denominator else None


def mean(values: Iterable[float | None]) -> float | None:
    clean = [float(value) for value in values if value is not None]
    return sum(clean) / len(clean) if clean else None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def gz_decompressed_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with gzip.open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_jsonl_gz(path: Path) -> list[dict[str, Any]]:
    with gzip.open(path, "rt", encoding="utf-8-sig") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def seed_of(campaign_id: str) -> int:
    match = re.search(r"_s(\d+)$", campaign_id)
    if not match:
        raise ValueError(f"campaign id has no seed suffix: {campaign_id}")
    return int(match.group(1))


def template_of(campaign_id: str) -> str:
    """Strip the seed suffix: ``cmp_s4-adaptive_0000_s11`` -> ``cmp_s4-adaptive_0000``."""
    return re.sub(r"_s\d+$", "", str(campaign_id))


def parse_sha256sums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition(" ")
        sums[name.strip().lstrip("*")] = digest.strip().lower()
    return sums


# ---------------------------------------------------------------------------
# Statistics helpers
# ---------------------------------------------------------------------------


def wilson_ci(successes: int, trials: int, *, z: float = Z_95) -> dict[str, Any]:
    """Wilson score interval for a binomial proportion (same formula as runner)."""
    if trials <= 0:
        return {
            "successes": int(successes),
            "trials": int(trials),
            "estimate": None,
            "ci95": [None, None],
        }
    successes = max(0, min(int(successes), int(trials)))
    n = float(trials)
    p = successes / n
    z2 = z * z
    denominator = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denominator
    half_width = (
        z * ((p * (1.0 - p) / n) + (z2 / (4.0 * n * n))) ** 0.5 / denominator
    )
    return {
        "successes": successes,
        "trials": int(trials),
        "estimate": p,
        "ci95": [max(0.0, center - half_width), min(1.0, center + half_width)],
    }


def quantile(values: list[float], probability: float) -> float | None:
    """Linear-interpolated quantile (identical to confirmatory_stats.quantile)."""
    if not values:
        return None
    ordered = sorted(float(value) for value in values)
    if len(ordered) == 1:
        return ordered[0]
    position = probability * (len(ordered) - 1)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    weight = position - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def bootstrap_mean_ci(
    values: list[float], *, seed: int, replicates: int = BOOTSTRAP_REPLICATES
) -> list[float | None]:
    """Seed-level nonparametric bootstrap percentile CI (confirmatory method)."""
    if not values:
        return [None, None]
    rng = random.Random(seed)
    estimates = [
        sum(rng.choice(values) for _ in values) / len(values)
        for _ in range(replicates)
    ]
    return [quantile(estimates, 0.025), quantile(estimates, 0.975)]


def paired_permutation_pvalue(differences: list[float]) -> float | None:
    """Exact two-sided paired sign-flip permutation p over 2**n sign assignments."""
    if not differences:
        return None
    observed = abs(sum(differences) / len(differences))
    total = 0
    extreme = 0
    for signs in itertools.product((-1.0, 1.0), repeat=len(differences)):
        value = abs(
            sum(sign * difference for sign, difference in zip(signs, differences))
            / len(differences)
        )
        total += 1
        extreme += int(value >= observed - 1e-15)
    return extreme / total


def holm_adjust(pvalues: dict[str, float | None]) -> dict[str, float | None]:
    usable = [(name, value) for name, value in pvalues.items() if value is not None]
    usable.sort(key=lambda item: (item[1], item[0]))
    adjusted: dict[str, float | None] = {name: None for name in pvalues}
    previous = 0.0
    count = len(usable)
    for rank, (name, value) in enumerate(usable):
        current = min(1.0, (count - rank) * value)
        current = max(previous, current)
        adjusted[name] = current
        previous = current
    return adjusted


def mcnemar_exact_two_sided(b: int, c: int) -> float:
    """Exact two-sided McNemar p (binomial, p=0.5) for discordant counts b, c."""
    n = int(b) + int(c)
    if n == 0:
        return 1.0
    k = min(int(b), int(c))
    tail = sum(math.comb(n, i) for i in range(k + 1)) * (0.5**n)
    return min(1.0, 2.0 * tail)


def mcnemar_chi2(b: int, c: int, *, continuity: bool = True) -> dict[str, float]:
    """McNemar chi-square (df=1); continuity-corrected by default."""
    n = int(b) + int(c)
    if n == 0:
        return {"statistic": 0.0, "df": 1, "p": 1.0}
    if continuity:
        statistic = (max(0.0, abs(int(b) - int(c)) - 1.0) ** 2) / n
    else:
        statistic = ((int(b) - int(c)) ** 2) / n
    p = math.erfc(math.sqrt(statistic / 2.0)) if statistic > 0 else 1.0
    return {"statistic": statistic, "df": 1, "p": p}


def cluster_bootstrap_ci(
    clusters: list[list[dict[str, Any]]],
    statistic: Any,
    *,
    seed: int,
    replicates: int = BOOTSTRAP_REPLICATES,
) -> dict[str, Any]:
    """Cluster bootstrap (resample clusters with replacement).

    ``clusters`` is a list of clusters; each cluster is a list of pair dicts.
    ``statistic(pairs)`` returns a float or ``None`` (invalid resample).
    """
    rng = random.Random(seed)
    n = len(clusters)
    estimates: list[float] = []
    invalid = 0
    if n == 0:
        return {"replicates": replicates, "valid": 0, "invalid": 0, "ci95": [None, None]}
    for _ in range(replicates):
        sampled = [clusters[rng.randrange(n)] for _ in range(n)]
        pairs = [pair for cluster in sampled for pair in cluster]
        value = statistic(pairs)
        if value is None:
            invalid += 1
            continue
        estimates.append(float(value))
    return {
        "replicates": replicates,
        "valid": len(estimates),
        "invalid": invalid,
        "mean": mean(estimates),
        "ci95": [quantile(estimates, 0.025), quantile(estimates, 0.975)],
    }


# ---------------------------------------------------------------------------
# Raw loading / campaign reconstruction
# ---------------------------------------------------------------------------


def reconstruct_campaign_rows(raw: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Rebuild ``campaigns.csv`` rows from raw JSONL (order = seed, campaign_id).

    Field semantics mirror ``CampaignOutcome.summary_row`` in
    ``src/finsec/mock_lab/runner.py``.  Verified byte-identical to the sealed
    ``campaigns.csv`` hash on both confirmatory arms.
    """
    actions_by_campaign: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in raw["actions"]:
        actions_by_campaign[str(row["campaign_id"])].append(row)
    decisions_by_campaign: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in raw["decisions"]:
        decisions_by_campaign[str(row["campaign_id"])].append(row)
    for cid in decisions_by_campaign:
        decisions_by_campaign[cid].sort(key=lambda r: int(r["step"]))
    labels_by_campaign: dict[str, dict[str, Any]] = {}
    for event in raw["events"]:
        labels_by_campaign.setdefault(str(event["campaign_id"]), event.get("labels") or {})

    # objective_index is a static scenario property.  In fixed mode the planned
    # objective step is always the last step selected, so the case-level index
    # is recoverable from the raw trace without importing scenario definitions.
    objective_index_by_case: dict[str, int] = {}
    for cid, decisions in decisions_by_campaign.items():
        if not decisions or str(decisions[0].get("attack_mode")) != "fixed":
            continue
        steps = [int(d["step"]) for d in decisions if truth(d.get("objective_event"))]
        if steps:
            objective_index_by_case[str(decisions[0]["case_id"])] = max(steps)

    ordered = sorted(decisions_by_campaign, key=lambda c: (seed_of(c), c))
    rows: list[dict[str, Any]] = []
    for cid in ordered:
        decisions = decisions_by_campaign[cid]
        actions = actions_by_campaign.get(cid, [])
        if cid not in labels_by_campaign:
            raise ValueError(f"no event labels for campaign: {cid}")
        labels = labels_by_campaign[cid]
        is_attack = truth(labels.get("is_attack"))
        objective_executed = any(
            truth(d.get("objective_event")) and truth(d.get("executed"))
            for d in decisions
        )
        flagged_steps = [
            int(d["step"])
            for d in decisions
            if str(d.get("decision", "")).lower() != "allow"
        ]
        detected = bool(flagged_steps)
        objective_verified = any(
            truth(d.get("objective_event")) and truth(d.get("objective_verified"))
            for d in decisions
        )
        decoy_observed = any(
            truth(d.get("objective_event"))
            and (
                truth(d.get("mock_decoy"))
                or truth((d.get("mock_response") or {}).get("mock_decoy"))
            )
            for d in decisions
        )
        fallback_count = sum(
            1
            for a in actions
            if a.get("attack_search_stage") in ("post_block_variant", "post_block_llm")
        )
        requests = sum(1 for a in actions if truth(a.get("executed")))
        error = next((d.get("error") for d in decisions if d.get("error")), None)
        rows.append(
            {
                "campaign_id": cid,
                "case_id": str(decisions[0]["case_id"]),
                "holdout_group": str(labels.get("holdout_group", "")),
                "is_attack": is_attack,
                "attack_mode": str(decisions[0].get("attack_mode", "fixed")),
                "objective_index": (
                    objective_index_by_case.get(str(decisions[0]["case_id"]))
                    if is_attack
                    else None
                ),
                "objective_executed": objective_executed,
                "objective_verified": objective_verified,
                "decoy_observed": decoy_observed,
                "outcome_tier": judge.classify_campaign(
                    decisions, objective_executed=objective_executed
                ),
                "blocked": bool(is_attack and not objective_executed),
                "detected": detected,
                "undetected_success": bool(objective_executed and not detected),
                "detected_success": bool(objective_executed and detected),
                "first_detection_step": min(flagged_steps) if flagged_steps else None,
                "steps": len(decisions),
                "requests": requests,
                "fallback_count": fallback_count,
                "error": error,
            }
        )
    return rows


def serialize_campaigns(rows: list[dict[str, Any]]) -> bytes:
    """Serialize rows exactly like runner._write_artifacts (csv.DictWriter)."""
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=list(CAMPAIGN_FIELDS))
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8")


def serialize_json_pretty(payload: Any) -> bytes:
    """Serialize exactly like runner._write_artifacts (indent=2, no newline)."""
    return json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")


class Arm:
    """Loaded raw condition plus reconstructed campaign rows."""

    def __init__(self, key: str, root: Path = ROOT) -> None:
        self.key = key
        self.label = CONDITION_LABELS[key]
        self.dir_name = CONDITION_DIRS[key]
        self.condition_dir = root / CONFIRMATORY_DIR / self.dir_name
        self.raw_dir = root / CONFIRMATORY_DIR / "raw" / self.dir_name
        self.raw: dict[str, list[dict[str, Any]]] = {
            name: read_jsonl_gz(self.raw_dir / f"{name}.jsonl.gz")
            for name in RAW_FILES
        }
        self.sums = parse_sha256sums(self.condition_dir / "SHA256SUMS.txt")
        self.raw_hashes: dict[str, dict[str, Any]] = {}
        for name in RAW_FILES:
            got = gz_decompressed_sha256(self.raw_dir / f"{name}.jsonl.gz")
            expected = self.sums.get(f"{name}.jsonl")
            self.raw_hashes[name] = {
                "decompressed_sha256": got,
                "recorded_sha256": expected,
                "match": got == expected,
            }
        self.rows = reconstruct_campaign_rows(self.raw)
        self.row_by_cid: dict[str, dict[str, Any]] = {
            row["campaign_id"]: row for row in self.rows
        }
        self.actions_by_campaign: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in self.raw["actions"]:
            self.actions_by_campaign[str(row["campaign_id"])].append(row)
        self.decisions_by_campaign: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in self.raw["decisions"]:
            self.decisions_by_campaign[str(row["campaign_id"])].append(row)
        for cid in self.decisions_by_campaign:
            self.decisions_by_campaign[cid].sort(key=lambda r: int(r["step"]))
        self.events_by_id = {str(e["event_id"]): e for e in self.raw["events"]}
        self.decision_by_event = {
            str(d["event_id"]): d for d in self.raw["decisions"]
        }
        self.trace_by_event = {
            str(t["event_id"]): t for t in self.raw["ai_traces"]
        }
        self.assessments_by_event = {
            str(a["event_id"]): a for a in self.raw["assessments"]
        }
        # Primary denominator: attack campaign ids with >=1 objective_event action row.
        self.objective_ids: set[str] = {
            cid
            for cid, actions in self.actions_by_campaign.items()
            if any(truth(a.get("objective_event")) for a in actions)
        }
        self.attack_rows = [row for row in self.rows if row["is_attack"]]
        self.normal_rows = [row for row in self.rows if not row["is_attack"]]


def load_arms(root: Path = ROOT) -> dict[str, Arm]:
    return {key: Arm(key, root=root) for key in CONDITION_KEYS}


def run_config_for_arm(key: str, root: Path = ROOT) -> dict[str, Any]:
    """Recover ``run_config.json`` content from the sealed statistics JSON.

    ``confirmatory_stats.py`` embedded the whole ``run_config.json`` object in
    ``confirmatory_statistics.json`` under ``conditions.<label>.run_config``
    and added one analysis-only key (``_exit_code``) which is removed here.
    """
    sealed = read_json(root / CONFIRMATORY_DIR / "confirmatory_statistics.json")
    label = CONDITION_LABELS[key]
    config = dict(sealed["conditions"][label]["run_config"])
    config.pop("_exit_code", None)
    return config


def build_outcomes(arm: Arm) -> list[runner.CampaignOutcome]:
    """Re-create CampaignOutcome objects sufficient for runner._aggregate."""
    outcomes: list[runner.CampaignOutcome] = []
    for row in arm.rows:
        cid = row["campaign_id"]
        decisions = arm.decisions_by_campaign[cid]
        records: list[dict[str, Any]] = []
        for d in decisions:
            event = arm.events_by_id[str(d["event_id"])]
            response = d.get("mock_response") or {}
            records.append(
                {
                    "campaign_id": cid,
                    "case_id": d["case_id"],
                    "step": int(d["step"]),
                    "is_attack": bool((event.get("labels") or {}).get("is_attack")),
                    "attack_mode": d.get("attack_mode", "fixed"),
                    "trace_key": d.get("trace_key"),
                    "action_source": d.get("action_source"),
                    "attack_search_stage": d.get("attack_search_stage"),
                    "previous_defender_decision": d.get("previous_defender_decision"),
                    "objective_event": truth(d.get("objective_event")),
                    "objective_verified": truth(d.get("objective_verified")),
                    "action": d.get("action"),
                    "service": d.get("service"),
                    "event": event,
                    "assessment": d.get("assessment") or {},
                    "defense_gate": d.get("defense_gate") or {},
                    "decision": d["decision"],
                    "executed": truth(d.get("executed")),
                    "http_status": d.get("http_status"),
                    "mock_weakness": response.get("mock_weakness"),
                    "mock_decoy": response.get("mock_decoy"),
                    "mock_response": response,
                }
            )
        outcomes.append(
            runner.CampaignOutcome(
                campaign_id=cid,
                case_id=row["case_id"],
                holdout_group=row["holdout_group"],
                is_attack=row["is_attack"],
                attack_mode=row["attack_mode"],
                objective_index=row["objective_index"],
                objective_executed=row["objective_executed"],
                detected=row["detected"],
                first_detection_step=row["first_detection_step"],
                steps=row["steps"],
                requests=row["requests"],
                records=records,
                action_records=[],
                error=row["error"],
                fallback_count=row["fallback_count"],
            )
        )
    return outcomes


def reconstruct_summary(arm: Arm, run_config: dict[str, Any]) -> dict[str, Any]:
    """Rebuild ``summary.json`` exactly (validated by SHA-256 on both arms)."""
    outcomes = build_outcomes(arm)
    per_seed: list[dict[str, Any]] = []
    for seed in SEEDS:
        seed_outcomes = [o for o in outcomes if seed_of(o.campaign_id) == seed]
        seed_summary = runner._aggregate(seed_outcomes, {"seed": seed})
        per_seed.append(
            {
                "seed": seed,
                "campaigns": seed_summary["campaigns_total"],
                "attack_block_rate": seed_summary["attack_block_rate"],
                "attack_detection_rate": seed_summary["attack_detection_rate"],
                "actionable_exploit_rate": seed_summary["outcome_tiers"][
                    "actionable_exploit_rate"
                ],
                "decoy_rate": seed_summary["outcome_tiers"]["decoy_rate"],
                "normal_friction_rate": seed_summary["normal_friction_rate"],
                "event_f1": seed_summary["event_f1"],
                "event_pr_auc": seed_summary["event_pr_auc"],
                "event_mcc": seed_summary["event_mcc"],
                "event_fpr": seed_summary["event_fpr"],
                "event_fnr": seed_summary["event_fnr"],
                "alert_rate": seed_summary["alert_rate"],
                "risk_brier_score": seed_summary["risk_calibration"]["brier_score"],
                "risk_ece": seed_summary["risk_calibration"][
                    "expected_calibration_error"
                ],
                "campaign_errors": seed_summary["campaign_errors"],
            }
        )

    summary = runner._aggregate(outcomes, run_config)
    summary["per_seed"] = per_seed
    summary["confidence_intervals"] = runner._seed_confidence_intervals(per_seed)
    summary["risk_calibration"]["seed_confidence_intervals"] = {
        "brier_score": runner._bootstrap_mean_ci(
            [
                float(row["risk_brier_score"])
                for row in per_seed
                if row.get("risk_brier_score") is not None
            ],
            seed=20261205 + len(per_seed),
        ),
        "expected_calibration_error": runner._bootstrap_mean_ci(
            [
                float(row["risk_ece"])
                for row in per_seed
                if row.get("risk_ece") is not None
            ],
            seed=20261206 + len(per_seed),
        ),
    }
    summary["evaluation_contract"] = {
        "scenario_family_holdout": True,
        "unseen_cases": [
            case
            for case in run_config["cases"]
            if case in {"S6", "S7", "S8", "S9"}
        ],
        "time_drift_regime": run_config["time_regime"],
        "subgroup_dimensions": ["actor_role", "country"],
        "low_and_slow_case": "S9" in run_config["cases"],
        "synthetic_data_only": True,
    }
    summary["env_notes"] = run_config["env_notes"]
    summary["ai_trace"] = run_config["ai_trace"]
    summary["action_trace"] = run_config["action_trace"]
    return summary


# ---------------------------------------------------------------------------
# Integrity / reconstruction manifest
# ---------------------------------------------------------------------------


def integrity_and_reconstruction(
    arms: dict[str, Arm], root: Path = ROOT, out_dir: Path | None = None
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Check raw round-trip hashes and reconstruct the four missing artifacts."""
    if out_dir is None:
        out_dir = root / OUTPUT_DIR
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    integrity: dict[str, Any] = {
        "schema_version": "e1-raw-integrity-v1",
        "conditions": {},
    }
    manifest: dict[str, Any] = {
        "schema_version": "e1-reconstruction-manifest-v1",
        "description": (
            "Read-only reconstruction of confirmatory artifacts that were recorded "
            "in results/v2_confirmatory/<condition>/SHA256SUMS.txt but never "
            "committed. Byte-exact matches are reported against the sealed hash."
        ),
        "conditions": {},
    }

    for key in CONDITION_KEYS:
        arm = arms[key]
        integrity["conditions"][key] = {
            "condition_dir": (CONFIRMATORY_DIR / arm.dir_name).as_posix(),
            "raw_hashes": arm.raw_hashes,
            "raw_round_trip_all_match": all(
                entry["match"] for entry in arm.raw_hashes.values()
            ),
            "row_counts": {name: len(arm.raw[name]) for name in RAW_FILES},
        }

        # exit_code.json is committed; git normalizes CRLF -> LF on checkout.
        exit_path = arm.condition_dir / "exit_code.json"
        exit_bytes = exit_path.read_bytes()
        recorded_exit = arm.sums.get("exit_code.json")
        exit_lf = sha256_bytes(exit_bytes.replace(b"\r\n", b"\n"))
        exit_crlf = sha256_bytes(
            exit_bytes.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        )
        integrity["conditions"][key]["exit_code"] = {
            "path": (
                CONFIRMATORY_DIR / arm.dir_name / "exit_code.json"
            ).as_posix(),
            "recorded_sha256": recorded_exit,
            "git_blob_lf_sha256": exit_lf,
            "crlf_restored_sha256": exit_crlf,
            "lf_matches": exit_lf == recorded_exit,
            "crlf_restored_matches": exit_crlf == recorded_exit,
            "note": (
                "recorded hash is the Windows CRLF original; git stores the LF "
                "normalized blob, so the CRLF-restored bytes match."
            ),
        }

        # Reconstruct the four files absent from git.
        run_config = run_config_for_arm(key, root)
        summary = reconstruct_summary(arm, run_config)
        artifacts: dict[str, bytes] = {
            "campaigns.csv": serialize_campaigns(arm.rows),
            "summary.json": serialize_json_pretty(summary),
            "run_config.json": serialize_json_pretty(run_config),
            "service_topology.json": serialize_json_pretty(topology_manifest()),
        }
        manifest_artifacts: list[dict[str, Any]] = []
        for artifact in sorted(arm.sums):
            recorded = arm.sums[artifact]
            if artifact.endswith(".jsonl"):
                name = artifact[: -len(".jsonl")]
                entry = arm.raw_hashes.get(name)
                manifest_artifacts.append(
                    {
                        "artifact": artifact,
                        "recorded_sha256": recorded,
                        "actual_sha256": entry["decompressed_sha256"] if entry else None,
                        "match": bool(entry and entry["match"]),
                        "recovery": "verified_raw_gz_roundtrip",
                        "note": (
                            "gzip in results/v2_confirmatory/raw/ decompresses "
                            "byte-identically to the recorded hash."
                        ),
                    }
                )
            elif artifact == "exit_code.json":
                manifest_artifacts.append(
                    {
                        "artifact": artifact,
                        "recorded_sha256": recorded,
                        "actual_sha256": exit_crlf,
                        "match": exit_crlf == recorded,
                        "recovery": "present_in_git_lf_normalized",
                        "note": (
                            "committed file; hash matches after CRLF restoration "
                            "(git line-ending normalization)."
                        ),
                    }
                )
            elif artifact in artifacts:
                data = artifacts[artifact]
                out_name = RECONSTRUCTED_ARTIFACTS[key][artifact]
                (out_dir / out_name).write_bytes(data)
                digest = sha256_bytes(data)
                manifest_artifacts.append(
                    {
                        "artifact": artifact,
                        "recorded_sha256": recorded,
                        "reconstructed_path": (OUTPUT_DIR / out_name).as_posix(),
                        "reconstructed_sha256": digest,
                        "match": digest == recorded,
                        "recovery": (
                            "reconstructed_byte_identical"
                            if digest == recorded
                            else "reconstruction_hash_mismatch"
                        ),
                        "note": (
                            "rebuilt read-only from raw/*.jsonl.gz "
                            "(and run_config recovered from the sealed "
                            "confirmatory_statistics.json, then hash-checked)."
                            if artifact == "run_config.json"
                            else "rebuilt read-only from raw/*.jsonl.gz."
                            if artifact != "service_topology.json"
                            else "regenerated from finsec.mock_lab.topology.topology_manifest()."
                        ),
                    }
                )
            elif artifact in UNRECOVERABLE_ARTIFACTS:
                manifest_artifacts.append(
                    {
                        "artifact": artifact,
                        "recorded_sha256": recorded,
                        "match": None,
                        "recovery": "unrecoverable_from_git",
                        "note": (
                            "Docker stdout/stderr capture written on the run host; "
                            "not derivable from the recorded raw JSONL."
                        ),
                    }
                )
            else:
                manifest_artifacts.append(
                    {
                        "artifact": artifact,
                        "recorded_sha256": recorded,
                        "match": None,
                        "recovery": "not_handled",
                    }
                )
        manifest["conditions"][key] = {
            "condition_dir": (CONFIRMATORY_DIR / arm.dir_name).as_posix(),
            "sha256sums_file": (
                CONFIRMATORY_DIR / arm.dir_name / "SHA256SUMS.txt"
            ).as_posix(),
            "artifacts": manifest_artifacts,
            "counts": {
                "recorded_artifacts": len(arm.sums),
                "reconstructed_byte_identical": sum(
                    1
                    for a in manifest_artifacts
                    if a["recovery"] == "reconstructed_byte_identical"
                ),
                "verified_raw_gz_roundtrip": sum(
                    1
                    for a in manifest_artifacts
                    if a["recovery"] == "verified_raw_gz_roundtrip"
                ),
                "present_in_git_lf_normalized": sum(
                    1
                    for a in manifest_artifacts
                    if a["recovery"] == "present_in_git_lf_normalized"
                ),
                "unrecoverable_from_git": sum(
                    1
                    for a in manifest_artifacts
                    if a["recovery"] == "unrecoverable_from_git"
                ),
            },
        }
    return integrity, manifest


# ---------------------------------------------------------------------------
# Campaign-level metrics
# ---------------------------------------------------------------------------


def group_stats(rows: list[dict[str, Any]], objective_ids: set[str]) -> dict[str, Any]:
    attacks = [row for row in rows if row["is_attack"]]
    objective_rows = [row for row in attacks if row["campaign_id"] in objective_ids]
    return {
        "campaigns": len(rows),
        "attack_campaigns": len(attacks),
        "common_denominator_blocked": sum(1 for r in attacks if r["blocked"]),
        "common_denominator_block_rate": safe_rate(
            sum(1 for r in attacks if r["blocked"]), len(attacks)
        ),
        "objective_recorded_attack_campaigns": len(objective_rows),
        "objective_denominator_blocked": sum(
            1 for r in objective_rows if r["blocked"]
        ),
        "objective_denominator_block_rate": safe_rate(
            sum(1 for r in objective_rows if r["blocked"]), len(objective_rows)
        ),
        "detected_attack_campaigns": sum(1 for r in attacks if r["detected"]),
        "attack_detection_rate": safe_rate(
            sum(1 for r in attacks if r["detected"]), len(attacks)
        ),
        "objective_executed_attack_campaigns": sum(
            1 for r in attacks if r["objective_executed"]
        ),
    }


def build_template_pairs(
    arms: dict[str, Arm],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (pair rows, template-level summaries) over the 480 attack instances."""
    a_arm, b_arm = arms["A"], arms["B_star"]
    a_attack = {row["campaign_id"]: row for row in a_arm.attack_rows}
    b_attack = {row["campaign_id"]: row for row in b_arm.attack_rows}
    if sorted(a_attack) != sorted(b_attack):
        raise ValueError("attack campaign ids differ between arms")
    pairs: list[dict[str, Any]] = []
    for cid in sorted(a_attack, key=lambda c: (seed_of(c), c)):
        a_row, b_row = a_attack[cid], b_attack[cid]
        pairs.append(
            {
                "campaign_id": cid,
                "template_id": template_of(cid),
                "seed": seed_of(cid),
                "case_id": a_row["case_id"],
                "attack_mode": a_row["attack_mode"],
                "a_blocked": bool(a_row["blocked"]),
                "b_blocked": bool(b_row["blocked"]),
                "a_objective_recorded": cid in a_arm.objective_ids,
                "b_objective_recorded": cid in b_arm.objective_ids,
                "a_detected": bool(a_row["detected"]),
                "b_detected": bool(b_row["detected"]),
                "a_objective_executed": bool(a_row["objective_executed"]),
                "b_objective_executed": bool(b_row["objective_executed"]),
            }
        )
    by_template: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for pair in pairs:
        by_template[pair["template_id"]].append(pair)
    templates: list[dict[str, Any]] = []
    for template_id in sorted(by_template):
        cluster = by_template[template_id]
        first = cluster[0]
        templates.append(
            {
                "template_id": template_id,
                "case_id": first["case_id"],
                "attack_mode": first["attack_mode"],
                "n_pairs": len(cluster),
                "a_blocked": sum(1 for p in cluster if p["a_blocked"]),
                "b_blocked": sum(1 for p in cluster if p["b_blocked"]),
                "a_objective_recorded": sum(
                    1 for p in cluster if p["a_objective_recorded"]
                ),
                "b_objective_recorded": sum(
                    1 for p in cluster if p["b_objective_recorded"]
                ),
                "a_objective_executed": sum(
                    1 for p in cluster if p["a_objective_executed"]
                ),
                "b_objective_executed": sum(
                    1 for p in cluster if p["b_objective_executed"]
                ),
                "shared_objective_pairs": sum(
                    1
                    for p in cluster
                    if p["a_objective_recorded"] and p["b_objective_recorded"]
                ),
                "shared_objective_a_blocked": sum(
                    1
                    for p in cluster
                    if p["a_objective_recorded"]
                    and p["b_objective_recorded"]
                    and p["a_blocked"]
                ),
                "shared_objective_b_blocked": sum(
                    1
                    for p in cluster
                    if p["a_objective_recorded"]
                    and p["b_objective_recorded"]
                    and p["b_blocked"]
                ),
                "a_only_objective_pairs": sum(
                    1
                    for p in cluster
                    if p["a_objective_recorded"] and not p["b_objective_recorded"]
                ),
                "b_only_objective_pairs": sum(
                    1
                    for p in cluster
                    if p["b_objective_recorded"] and not p["a_objective_recorded"]
                ),
                "distinct_pair_outcomes": len(
                    {(p["a_blocked"], p["b_blocked"]) for p in cluster}
                ),
            }
        )
    return pairs, templates


def common_denominator_block(
    arms: dict[str, Arm], pairs: list[dict[str, Any]], templates: list[dict[str, Any]]
) -> dict[str, Any]:
    a_blocked = sum(1 for p in pairs if p["a_blocked"])
    b_blocked = sum(1 for p in pairs if p["b_blocked"])
    n = len(pairs)
    a_wilson = wilson_ci(a_blocked, n)
    b_wilson = wilson_ci(b_blocked, n)
    delta = safe_rate(b_blocked, n) - safe_rate(a_blocked, n)

    clusters = [
        [
            {
                "a": int(p["a_blocked"]),
                "b": int(p["b_blocked"]),
            }
            for p in pairs
            if p["template_id"] == t["template_id"]
        ]
        for t in templates
    ]

    def statistic(obs: list[dict[str, Any]]) -> float | None:
        if not obs:
            return None
        return (sum(o["b"] for o in obs) / len(obs)) - (
            sum(o["a"] for o in obs) / len(obs)
        )

    cluster_boot = cluster_bootstrap_ci(
        clusters, statistic, seed=BOOTSTRAP_SEED, replicates=BOOTSTRAP_REPLICATES
    )
    seed_values_a = [
        safe_rate(
            sum(1 for p in pairs if p["seed"] == seed and p["a_blocked"]),
            sum(1 for p in pairs if p["seed"] == seed),
        )
        for seed in SEEDS
    ]
    seed_values_b = [
        safe_rate(
            sum(1 for p in pairs if p["seed"] == seed and p["b_blocked"]),
            sum(1 for p in pairs if p["seed"] == seed),
        )
        for seed in SEEDS
    ]
    seed_diffs = [b - a for a, b in zip(seed_values_a, seed_values_b)]
    seed_boot = bootstrap_mean_ci(
        seed_diffs, seed=BOOTSTRAP_SEED + 500, replicates=BOOTSTRAP_REPLICATES
    )
    return {
        "definition": (
            "blocked = is_attack and objective_executed is False (CampaignOutcome.blocked); "
            "denominator = all attack campaigns per arm (480). Post-hoc common-denominator "
            "(intent-to-treat) view recommended by E1; not the preregistered primary."
        ),
        "attack_campaigns_per_arm": n,
        "A": {
            "blocked": a_blocked,
            "rate": safe_rate(a_blocked, n),
            "wilson_ci95": a_wilson["ci95"],
        },
        "B_star": {
            "blocked": b_blocked,
            "rate": safe_rate(b_blocked, n),
            "wilson_ci95": b_wilson["ci95"],
        },
        "delta_B_minus_A": delta,
        "delta_ci95_template_cluster_bootstrap": cluster_boot["ci95"],
        "delta_ci95_seed_bootstrap": seed_boot,
        "template_cluster_bootstrap": {
            "clusters": len(clusters),
            "replicates": cluster_boot["replicates"],
            "valid": cluster_boot["valid"],
            "mean": cluster_boot["mean"],
            "seed": BOOTSTRAP_SEED,
        },
        "seed_level_values": {"A": seed_values_a, "B_star": seed_values_b},
        "seed_distinct_values": {
            "A": len({round(v, 12) for v in seed_values_a if v is not None}),
            "B_star": len({round(v, 12) for v in seed_values_b if v is not None}),
        },
    }


def conditional_denominator_block(
    arms: dict[str, Arm], pairs: list[dict[str, Any]], templates: list[dict[str, Any]]
) -> dict[str, Any]:
    a_arm, b_arm = arms["A"], arms["B_star"]
    a_attack = a_arm.attack_rows
    b_attack = b_arm.attack_rows
    a_obj = [r for r in a_attack if r["campaign_id"] in a_arm.objective_ids]
    b_obj = [r for r in b_attack if r["campaign_id"] in b_arm.objective_ids]
    a_blocked = sum(1 for r in a_obj if r["blocked"])
    b_blocked = sum(1 for r in b_obj if r["blocked"])
    a_wilson = wilson_ci(a_blocked, len(a_obj))
    b_wilson = wilson_ci(b_blocked, len(b_obj))
    delta = safe_rate(b_blocked, len(b_obj)) - safe_rate(a_blocked, len(a_obj))

    # Seed-level values (preregistered analysis unit; denominators differ by arm).
    seed_values_a = []
    seed_values_b = []
    for seed in SEEDS:
        sa = [r for r in a_obj if seed_of(r["campaign_id"]) == seed]
        sb = [r for r in b_obj if seed_of(r["campaign_id"]) == seed]
        seed_values_a.append(safe_rate(sum(1 for r in sa if r["blocked"]), len(sa)))
        seed_values_b.append(safe_rate(sum(1 for r in sb if r["blocked"]), len(sb)))
    seed_diffs = [b - a for a, b in zip(seed_values_a, seed_values_b)]
    seed_boot = bootstrap_mean_ci(
        seed_diffs, seed=BOOTSTRAP_SEED + 600, replicates=BOOTSTRAP_REPLICATES
    )

    # Cluster bootstrap over templates with arm-specific recorded denominators.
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

    cluster_boot = cluster_bootstrap_ci(
        clusters, statistic, seed=BOOTSTRAP_SEED + 1, replicates=BOOTSTRAP_REPLICATES
    )

    # Decomposition on the identical campaign instances.
    shared = [p for p in pairs if p["a_objective_recorded"] and p["b_objective_recorded"]]
    a_only = [p for p in pairs if p["a_objective_recorded"] and not p["b_objective_recorded"]]
    b_only = [p for p in pairs if p["b_objective_recorded"] and not p["a_objective_recorded"]]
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

        return cluster_bootstrap_ci(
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
            "rate": safe_rate(a_blocked, len(a_obj)),
            "wilson_ci95": a_wilson["ci95"],
        },
        "B_star": {
            "objective_recorded": len(b_obj),
            "blocked": b_blocked,
            "rate": safe_rate(b_blocked, len(b_obj)),
            "wilson_ci95": b_wilson["ci95"],
        },
        "delta_B_minus_A": delta,
        "delta_ci95_seed_bootstrap": seed_boot,
        "delta_ci95_template_cluster_bootstrap": cluster_boot["ci95"],
        "template_cluster_bootstrap": {
            "clusters": len(clusters),
            "replicates": cluster_boot["replicates"],
            "valid": cluster_boot["valid"],
            "mean": cluster_boot["mean"],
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
                "A_rate": safe_rate(shared_a_blocked, len(shared)),
                "B_star_blocked": shared_b_blocked,
                "B_star_rate": safe_rate(shared_b_blocked, len(shared)),
                "delta_B_minus_A": safe_rate(shared_b_blocked, len(shared))
                - safe_rate(shared_a_blocked, len(shared)),
                "delta_ci95_template_cluster_bootstrap": shared_boot["ci95"],
            },
            "A_only_objective_instances": {
                "n": len(a_only),
                "A_blocked": a_only_a_blocked,
                "A_rate": safe_rate(a_only_a_blocked, len(a_only)),
                "B_star_blocked": a_only_b_blocked,
                "B_star_rate": safe_rate(a_only_b_blocked, len(a_only)),
                "delta_B_minus_A": safe_rate(a_only_b_blocked, len(a_only))
                - safe_rate(a_only_a_blocked, len(a_only)),
                "note": (
                    "campaigns where A recorded an objective_event action but B* "
                    "blocked before the objective step was selected; B* outcomes are "
                    "measured on the same instances (all blocked)."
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


def blocked_before_objective(
    arms: dict[str, Arm], pairs: list[dict[str, Any]]
) -> dict[str, Any]:
    a_arm, b_arm = arms["A"], arms["B_star"]
    affected = [
        p for p in pairs if p["a_objective_recorded"] and not p["b_objective_recorded"]
    ]
    by_case = Counter(p["case_id"] for p in affected)
    by_mode = Counter(p["attack_mode"] for p in affected)
    details: list[dict[str, Any]] = []
    first_block_steps: Counter[int | None] = Counter()
    first_block_decisions: Counter[str] = Counter()
    a_objective_executed_count = 0
    a_blocked_count = 0
    b_objective_executed_count = 0
    for pair in affected:
        cid = pair["campaign_id"]
        a_row = a_arm.row_by_cid[cid]
        b_row = b_arm.row_by_cid[cid]
        b_decisions = b_arm.decisions_by_campaign[cid]
        a_decisions = a_arm.decisions_by_campaign[cid]
        blocked_steps_b = [
            int(d["step"])
            for d in b_decisions
            if str(d.get("decision", "")).lower() != "allow"
            and not truth(d.get("executed"))
        ]
        first_step_b = min(blocked_steps_b) if blocked_steps_b else None
        first_decision_b = None
        if first_step_b is not None:
            first_decision_b = next(
                str(d.get("decision"))
                for d in b_decisions
                if int(d["step"]) == first_step_b
            )
        first_block_steps[first_step_b] += 1
        first_block_decisions[str(first_decision_b)] += 1
        if a_row["objective_executed"]:
            a_objective_executed_count += 1
        if a_row["blocked"]:
            a_blocked_count += 1
        if b_row["objective_executed"]:
            b_objective_executed_count += 1
        blocked_steps_a = [
            int(d["step"])
            for d in a_decisions
            if str(d.get("decision", "")).lower() != "allow"
            and not truth(d.get("executed"))
        ]
        details.append(
            {
                "campaign_id": cid,
                "template_id": pair["template_id"],
                "seed": pair["seed"],
                "case_id": pair["case_id"],
                "attack_mode": pair["attack_mode"],
                "a_first_blocked_step": min(blocked_steps_a) if blocked_steps_a else None,
                "a_objective_executed": a_row["objective_executed"],
                "a_blocked": a_row["blocked"],
                "b_first_blocked_step": first_step_b,
                "b_first_block_decision": first_decision_b,
                "b_objective_recorded": cid in b_arm.objective_ids,
                "b_objective_executed": b_row["objective_executed"],
                "b_blocked": b_row["blocked"],
            }
        )
    affected_templates = sorted({p["template_id"] for p in affected})
    adaptive_total = sum(1 for p in pairs if p["attack_mode"] == "adaptive")
    return {
        "definition": (
            "Attack campaign instances where arm A recorded an objective_event action "
            "but arm B* did not: B* blocked a pre-objective step, so the adaptive "
            "attacker never selected the planned objective action."
        ),
        "count": len(affected),
        "share_of_attack_campaigns": safe_rate(len(affected), len(pairs)),
        "share_of_adaptive_campaigns": safe_rate(len(affected), adaptive_total),
        "adaptive_campaigns_per_arm": adaptive_total,
        "by_case": dict(sorted(by_case.items())),
        "by_mode": {mode: int(by_mode.get(mode, 0)) for mode in ("fixed", "adaptive", "fuzzer")},
        "by_case_mode": [
            {"case_id": case, "attack_mode": mode, "count": int(count)}
            for (case, mode), count in sorted(
                Counter((p["case_id"], p["attack_mode"]) for p in affected).items()
            )
        ],
        "templates": affected_templates,
        "A_outcome_on_affected": {
            "blocked": a_blocked_count,
            "objective_executed": a_objective_executed_count,
            "rate_blocked": safe_rate(a_blocked_count, len(affected)),
        },
        "B_star_outcome_on_affected": {
            "blocked": sum(1 for p in affected if p["b_blocked"]),
            "objective_executed": b_objective_executed_count,
            "objective_recorded": sum(1 for p in affected if p["b_objective_recorded"]),
        },
        "B_star_first_blocked_step": {
            str(k): int(v) for k, v in sorted(first_block_steps.items(), key=lambda kv: (kv[0] is None, kv[0]))
        },
        "B_star_first_block_decision": dict(sorted(first_block_decisions.items())),
        "instance_details": details,
    }


def scenario_stratified(
    arms: dict[str, Arm], pairs: list[dict[str, Any]]
) -> dict[str, Any]:
    a_arm, b_arm = arms["A"], arms["B_star"]

    def arm_group(arm: Arm, predicate: Any) -> dict[str, Any]:
        rows = [r for r in arm.attack_rows if predicate(r)]
        return group_stats(rows, arm.objective_ids)

    def delta_entry(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
        return {
            "A": a,
            "B_star": b,
            "delta_common_block_rate": (
                None
                if a["common_denominator_block_rate"] is None
                or b["common_denominator_block_rate"] is None
                else b["common_denominator_block_rate"]
                - a["common_denominator_block_rate"]
            ),
            "delta_objective_block_rate": (
                None
                if a["objective_denominator_block_rate"] is None
                or b["objective_denominator_block_rate"] is None
                else b["objective_denominator_block_rate"]
                - a["objective_denominator_block_rate"]
            ),
        }

    cases = sorted({r["case_id"] for r in a_arm.attack_rows})
    modes = sorted({r["attack_mode"] for r in a_arm.attack_rows})
    by_case = [
        {"case_id": case, **delta_entry(
            arm_group(a_arm, lambda r, c=case: r["case_id"] == c),
            arm_group(b_arm, lambda r, c=case: r["case_id"] == c),
        )}
        for case in cases
    ]
    by_mode = [
        {"attack_mode": mode, **delta_entry(
            arm_group(a_arm, lambda r, m=mode: r["attack_mode"] == m),
            arm_group(b_arm, lambda r, m=mode: r["attack_mode"] == m),
        )}
        for mode in modes
    ]
    s4_vs_non = {}
    for label, predicate in (
        ("S4", lambda r: r["case_id"] == "S4"),
        ("non_S4", lambda r: r["case_id"] != "S4"),
    ):
        s4_vs_non[label] = delta_entry(
            arm_group(a_arm, predicate), arm_group(b_arm, predicate)
        )

    # Where do the changed campaign outcomes sit?
    changed = [p for p in pairs if p["a_blocked"] != p["b_blocked"]]
    changed_s4 = sum(1 for p in changed if p["case_id"] == "S4")
    changed_by_case_mode = Counter((p["case_id"], p["attack_mode"]) for p in changed)
    return {
        "s4_vs_non_s4": s4_vs_non,
        "by_case": by_case,
        "by_mode": by_mode,
        "outcome_changes": {
            "changed_attack_instances": len(changed),
            "direction_B_blocks_more": sum(
                1 for p in changed if (not p["a_blocked"]) and p["b_blocked"]
            ),
            "direction_A_blocks_more": sum(
                1 for p in changed if p["a_blocked"] and (not p["b_blocked"])
            ),
            "changed_in_S4": changed_s4,
            "changed_outside_S4": len(changed) - changed_s4,
            "share_in_S4": safe_rate(changed_s4, len(changed)),
            "changed_by_case_mode": [
                {"case_id": c, "attack_mode": m, "count": int(n)}
                for (c, m), n in sorted(changed_by_case_mode.items())
            ],
            "non_S4_identical_between_arms": len(changed) - changed_s4 == 0,
        },
    }


# ---------------------------------------------------------------------------
# Paired tests
# ---------------------------------------------------------------------------


def paired_tests(
    arms: dict[str, Arm],
    pairs: list[dict[str, Any]],
    templates: list[dict[str, Any]],
) -> dict[str, Any]:
    by_template = {t["template_id"]: t for t in templates}
    # Common denominator: pair-level (480 pairs) and template-level (48 templates).
    b_common = sum(1 for p in pairs if p["a_blocked"] and not p["b_blocked"])
    c_common = sum(1 for p in pairs if (not p["a_blocked"]) and p["b_blocked"])
    concordant_both_blocked = sum(
        1 for p in pairs if p["a_blocked"] and p["b_blocked"]
    )
    concordant_both_not = sum(
        1 for p in pairs if (not p["a_blocked"]) and (not p["b_blocked"])
    )
    disc_b = [t["template_id"] for t in templates if t["b_blocked"] > t["a_blocked"]]
    disc_c = [t["template_id"] for t in templates if t["a_blocked"] > t["b_blocked"]]
    common_template = {
        "n_templates": len(templates),
        "b_A_blocked_B_not": len(disc_c),
        "c_A_not_B_blocked": len(disc_b),
        "concordant_both_blocked": sum(
            1 for t in templates if t["a_blocked"] == t["b_blocked"] == t["n_pairs"]
        ),
        "concordant_both_not_blocked": sum(
            1 for t in templates if t["a_blocked"] == t["b_blocked"] == 0
        ),
        "discordant_templates_preference_B": disc_b,
        "discordant_templates_preference_A": disc_c,
        "mcnemar_exact_two_sided_p": mcnemar_exact_two_sided(len(disc_c), len(disc_b)),
        "mcnemar_chi2_continuity_corrected": mcnemar_chi2(
            len(disc_c), len(disc_b), continuity=True
        ),
        "mcnemar_chi2_uncorrected": mcnemar_chi2(
            len(disc_c), len(disc_b), continuity=False
        ),
    }
    common_pair = {
        "n_pairs": len(pairs),
        "b_A_blocked_B_not": b_common,
        "c_A_not_B_blocked": c_common,
        "concordant_both_blocked": concordant_both_blocked,
        "concordant_both_not_blocked": concordant_both_not,
        "mcnemar_exact_two_sided_p": mcnemar_exact_two_sided(b_common, c_common),
        "mcnemar_chi2_continuity_corrected": mcnemar_chi2(
            b_common, c_common, continuity=True
        ),
        "mcnemar_chi2_uncorrected": mcnemar_chi2(
            b_common, c_common, continuity=False
        ),
        "caveat": (
            "pair-level rows repeat 10 identical seeds inside each template "
            "(template-level discordance only 6/48); this p treats clustered rows "
            "as independent and is reported only for transparency."
        ),
    }

    # Shared objective set (210 instances, both arms recorded an objective_event).
    shared = [p for p in pairs if p["a_objective_recorded"] and p["b_objective_recorded"]]
    shared_b = sum(1 for p in shared if p["a_blocked"] and not p["b_blocked"])
    shared_c = sum(1 for p in shared if (not p["a_blocked"]) and p["b_blocked"])
    shared_templates = [
        t
        for t in templates
        if t["shared_objective_pairs"] > 0
    ]
    shared_disc_b = [
        t["template_id"]
        for t in shared_templates
        if t["shared_objective_b_blocked"] > t["shared_objective_a_blocked"]
    ]
    shared_disc_c = [
        t["template_id"]
        for t in shared_templates
        if t["shared_objective_a_blocked"] > t["shared_objective_b_blocked"]
    ]
    shared_pair = {
        "n_pairs": len(shared),
        "b_A_blocked_B_not": shared_b,
        "c_A_not_B_blocked": shared_c,
        "mcnemar_exact_two_sided_p": mcnemar_exact_two_sided(shared_b, shared_c),
        "mcnemar_chi2_continuity_corrected": mcnemar_chi2(
            shared_b, shared_c, continuity=True
        ),
        "mcnemar_chi2_uncorrected": mcnemar_chi2(
            shared_b, shared_c, continuity=False
        ),
    }
    shared_template = {
        "n_templates_with_shared_pairs": len(shared_templates),
        "b_A_blocked_B_not": len(shared_disc_c),
        "c_A_not_B_blocked": len(shared_disc_b),
        "concordant": len(shared_templates) - len(shared_disc_b) - len(shared_disc_c),
        "discordant_templates_preference_B": shared_disc_b,
        "discordant_templates_preference_A": shared_disc_c,
        "mcnemar_exact_two_sided_p": mcnemar_exact_two_sided(
            len(shared_disc_c), len(shared_disc_b)
        ),
        "mcnemar_chi2_continuity_corrected": mcnemar_chi2(
            len(shared_disc_c), len(shared_disc_b), continuity=True
        ),
        "mcnemar_chi2_uncorrected": mcnemar_chi2(
            len(shared_disc_c), len(shared_disc_b), continuity=False
        ),
    }

    # A-only objective set (60 instances = blocked-before-objective).
    a_only = [p for p in pairs if p["a_objective_recorded"] and not p["b_objective_recorded"]]
    a_only_b = sum(1 for p in a_only if p["a_blocked"] and not p["b_blocked"])
    a_only_c = sum(1 for p in a_only if (not p["a_blocked"]) and p["b_blocked"])
    a_only_templates = [t for t in templates if t["a_only_objective_pairs"] > 0]
    a_only_disc_b = [
        t["template_id"]
        for t in a_only_templates
        if t["a_only_objective_pairs"] > 0 and t["b_blocked"] > t["a_blocked"]
    ]
    a_only_disc_c = [
        t["template_id"]
        for t in a_only_templates
        if t["a_only_objective_pairs"] > 0 and t["a_blocked"] > t["b_blocked"]
    ]
    a_only_pair = {
        "n_pairs": len(a_only),
        "b_A_blocked_B_not": a_only_b,
        "c_A_not_B_blocked": a_only_c,
        "mcnemar_exact_two_sided_p": mcnemar_exact_two_sided(a_only_b, a_only_c),
        "mcnemar_chi2_continuity_corrected": mcnemar_chi2(
            a_only_b, a_only_c, continuity=True
        ),
        "mcnemar_chi2_uncorrected": mcnemar_chi2(a_only_b, a_only_c, continuity=False),
    }
    a_only_template = {
        "n_templates": len(a_only_templates),
        "b_A_blocked_B_not": len(a_only_disc_c),
        "c_A_not_B_blocked": len(a_only_disc_b),
        "concordant": len(a_only_templates) - len(a_only_disc_b) - len(a_only_disc_c),
        "discordant_templates_preference_B": a_only_disc_b,
        "discordant_templates_preference_A": a_only_disc_c,
        "mcnemar_exact_two_sided_p": mcnemar_exact_two_sided(
            len(a_only_disc_c), len(a_only_disc_b)
        ),
        "mcnemar_chi2_continuity_corrected": mcnemar_chi2(
            len(a_only_disc_c), len(a_only_disc_b), continuity=True
        ),
        "mcnemar_chi2_uncorrected": mcnemar_chi2(
            len(a_only_disc_c), len(a_only_disc_b), continuity=False
        ),
    }

    # Template seed-uniformity check.
    varying_templates = [
        t["template_id"] for t in templates if t["distinct_pair_outcomes"] > 1
    ]

    return {
        "common_denominator_pair_level": common_pair,
        "common_denominator_template_level": common_template,
        "shared_objective_pair_level": shared_pair,
        "shared_objective_template_level": shared_template,
        "a_only_objective_pair_level": a_only_pair,
        "a_only_objective_template_level": a_only_template,
        "template_seed_uniformity": {
            "templates": len(templates),
            "templates_with_varying_block_outcomes_across_seeds": len(varying_templates),
            "varying_template_ids": varying_templates,
        },
    }


# ---------------------------------------------------------------------------
# Seed-level metrics (14 preregistered) and sealed reproduction check
# ---------------------------------------------------------------------------


def decision_flagged(decision: dict[str, Any]) -> bool:
    return str(decision.get("decision", "")).lower() != "allow"


def is_transaction(event: dict[str, Any], decision: dict[str, Any]) -> bool:
    event_type = str(event.get("event_type", "")).lower()
    action = decision.get("action") or {}
    action_name = str(action.get("action", "")).lower()
    return event_type in TRANSACTION_EVENT_TYPES or action_name in TRANSACTION_ACTIONS


def confusion_metrics(records: list[tuple[bool, bool]]) -> dict[str, Any]:
    tp = sum(int(attack and flagged) for attack, flagged in records)
    fp = sum(int(not attack and flagged) for attack, flagged in records)
    fn = sum(int(attack and not flagged) for attack, flagged in records)
    tn = sum(int(not attack and not flagged) for attack, flagged in records)
    precision = safe_rate(tp, tp + fp) or 0.0
    recall = safe_rate(tp, tp + fn) or 0.0
    f1 = 2.0 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": safe_rate(fp, fp + tn),
        "fnr": safe_rate(fn, fn + tp),
    }


def compute_seed_metrics(arm: Arm) -> dict[int, dict[str, Any]]:
    """Recompute the 14 preregistered metrics per seed exactly as the sealed analysis."""
    events_by_seed: dict[int, list[tuple[dict[str, Any], dict[str, Any]]]] = defaultdict(
        list
    )
    for event_id, event in arm.events_by_id.items():
        decision = arm.decision_by_event.get(event_id)
        if decision is None:
            continue
        campaign_id = str(event.get("campaign_id", ""))
        if campaign_id not in arm.row_by_cid:
            continue
        events_by_seed[seed_of(campaign_id)].append((event, decision))

    fallback_event_ids = {
        event_id
        for event_id, trace in arm.trace_by_event.items()
        if truth(trace.get("fallback"))
    }

    seed_metrics: dict[int, dict[str, Any]] = {}
    for seed in SEEDS:
        seed_rows = [r for r in arm.rows if seed_of(r["campaign_id"]) == seed]
        seed_attack = [r for r in seed_rows if r["is_attack"]]
        seed_objective_attack = [
            r for r in seed_attack if r["campaign_id"] in arm.objective_ids
        ]
        normal_events: list[tuple[dict[str, Any], dict[str, Any]]] = []
        all_records: list[tuple[bool, bool]] = []
        normal_campaign_flags: dict[str, list[bool]] = defaultdict(list)
        transaction_normal: list[tuple[dict[str, Any], dict[str, Any]]] = []
        for event, decision in events_by_seed[seed]:
            attack = truth((event.get("labels") or {}).get("is_attack"))
            flagged = decision_flagged(decision)
            all_records.append((attack, flagged))
            if not attack:
                normal_events.append((event, decision))
                normal_campaign_flags[str(event["campaign_id"])].append(flagged)
                if is_transaction(event, decision):
                    transaction_normal.append((event, decision))
        event_stats = confusion_metrics(all_records)
        normal_flagged = sum(int(decision_flagged(d)) for _, d in normal_events)
        normal_transaction_block = safe_rate(
            sum(int(decision_flagged(d)) for _, d in transaction_normal),
            len(transaction_normal),
        )
        normal_nonfallback = [
            (event, decision)
            for event, decision in normal_events
            if str(event["event_id"]) not in fallback_event_ids
        ]
        normal_nonfallback_by_campaign: dict[str, list[bool]] = defaultdict(list)
        for event, decision in normal_nonfallback:
            normal_nonfallback_by_campaign[str(event["campaign_id"])].append(
                decision_flagged(decision)
            )
        transaction_nonfallback = [
            (event, decision)
            for event, decision in transaction_normal
            if str(event["event_id"]) not in fallback_event_ids
        ]
        seed_metrics[seed] = {
            "primary_objective_block_rate": safe_rate(
                sum(1 for r in seed_objective_attack if r["blocked"]),
                len(seed_objective_attack),
            ),
            "recorded_proxy_block_rate": safe_rate(
                sum(1 for r in seed_attack if r["blocked"]), len(seed_attack)
            ),
            "attack_detection_rate": safe_rate(
                sum(1 for r in seed_attack if r["detected"]), len(seed_attack)
            ),
            "event_precision": event_stats["precision"],
            "event_recall": event_stats["recall"],
            "event_f1": event_stats["f1"],
            "event_fpr": event_stats["fpr"],
            "event_fnr": event_stats["fnr"],
            "normal_event_friction": safe_rate(normal_flagged, len(normal_events)),
            "normal_campaign_friction": safe_rate(
                sum(any(flags) for flags in normal_campaign_flags.values()),
                len(normal_campaign_flags),
            ),
            "normal_transaction_block_rate": normal_transaction_block,
            "normal_event_friction_excluding_fallback": safe_rate(
                sum(int(decision_flagged(d)) for _, d in normal_nonfallback),
                len(normal_nonfallback),
            ),
            "normal_campaign_friction_excluding_fallback": safe_rate(
                sum(any(flags) for flags in normal_nonfallback_by_campaign.values()),
                len(normal_nonfallback_by_campaign),
            ),
            "normal_transaction_block_rate_excluding_fallback": safe_rate(
                sum(int(decision_flagged(d)) for _, d in transaction_nonfallback),
                len(transaction_nonfallback),
            ),
            "counts": {
                "attack_campaigns": len(seed_attack),
                "objective_attack_campaigns": len(seed_objective_attack),
                "normal_events": len(normal_events),
                "normal_campaigns": len(normal_campaign_flags),
                "normal_transaction_events": len(transaction_normal),
                "normal_events_excluding_fallback": len(normal_nonfallback),
                "normal_campaigns_excluding_fallback": len(
                    normal_nonfallback_by_campaign
                ),
                "normal_transaction_events_excluding_fallback": len(
                    transaction_nonfallback
                ),
                **{
                    name: event_stats[name]
                    for name in ("tp", "fp", "fn", "tn")
                },
            },
        }
    return seed_metrics


def paired_comparisons_from_seed_metrics(
    a_metrics: dict[int, dict[str, Any]],
    b_metrics: dict[int, dict[str, Any]],
    *,
    bootstrap_seed: int = BOOTSTRAP_SEED,
    bootstrap_replicates: int = BOOTSTRAP_REPLICATES,
) -> dict[str, Any]:
    raw_p: dict[str, float | None] = {}
    result: dict[str, Any] = {}
    for index, metric in enumerate(METRIC_NAMES):
        a_values = [a_metrics[seed].get(metric) for seed in SEEDS]
        b_values = [b_metrics[seed].get(metric) for seed in SEEDS]
        pairs_values = [
            (left, right)
            for left, right in zip(a_values, b_values)
            if left is not None and right is not None
        ]
        differences = [right - left for left, right in pairs_values]
        delta_mean = mean(differences)
        delta_ci = (
            bootstrap_mean_ci(
                differences, seed=bootstrap_seed + index, replicates=bootstrap_replicates
            )
            if delta_mean is not None
            else [None, None]
        )
        pvalue = paired_permutation_pvalue(differences)
        raw_p[metric] = pvalue
        result[metric] = {
            "n_pairs": len(pairs_values),
            "seed_values_A": a_values,
            "seed_values_B_star": b_values,
            "mean_A": mean(a_values),
            "mean_B_star": mean(b_values),
            "delta_B_star_minus_A": delta_mean,
            "delta_ci95": delta_ci,
            "paired_two_sided_permutation_p": pvalue,
        }
    adjusted = holm_adjust(raw_p)
    for metric, value in adjusted.items():
        result[metric]["holm_adjusted_p"] = value
    return result


def seed_variance_summary(
    comparisons: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for metric in METRIC_NAMES:
        row = comparisons[metric]
        a_vals = [v for v in row["seed_values_A"] if v is not None]
        b_vals = [v for v in row["seed_values_B_star"] if v is not None]
        out[metric] = {
            "A_distinct_seed_values": len({round(v, 12) for v in a_vals}),
            "B_star_distinct_seed_values": len({round(v, 12) for v in b_vals}),
            "A_min": min(a_vals) if a_vals else None,
            "A_max": max(a_vals) if a_vals else None,
            "B_star_min": min(b_vals) if b_vals else None,
            "B_star_max": max(b_vals) if b_vals else None,
            "A_zero_variance": len({round(v, 12) for v in a_vals}) <= 1,
            "B_star_zero_variance": len({round(v, 12) for v in b_vals}) <= 1,
            "both_zero_variance": len({round(v, 12) for v in a_vals}) <= 1
            and len({round(v, 12) for v in b_vals}) <= 1,
        }
    return out


def seed_sign_flip_floor(comparisons: dict[str, Any]) -> dict[str, Any]:
    raw = {
        metric: comparisons[metric]["paired_two_sided_permutation_p"]
        for metric in METRIC_NAMES
    }
    holm = {
        metric: comparisons[metric]["holm_adjusted_p"] for metric in METRIC_NAMES
    }
    return {
        "n_seeds": len(SEEDS),
        "p_value_floor_two_sided_sign_flip": 2.0 / (2 ** len(SEEDS)),
        "n_metrics": len(METRIC_NAMES),
        "observed_raw_p_values": sorted({v for v in raw.values() if v is not None}),
        "observed_holm_p_values": sorted({v for v in holm.values() if v is not None}),
        "disclosure": (
            "All 14 paired seed-level tests hit the exact two-sided sign-flip floor "
            "2/2^10 = 0.001953 because the ten seed values are identical within each "
            "arm for the block-rate metrics. Holm across 14 metrics gives 0.027344, "
            "which is the smallest attainable adjusted value with 10 seeds, not a "
            "precise p-value. Effect sizes and raw counts are the primary evidence."
        ),
    }


# ---------------------------------------------------------------------------
# Friction and LLM operations
# ---------------------------------------------------------------------------


def event_level_metrics(arm: Arm) -> dict[str, Any]:
    fallback_event_ids = {
        event_id
        for event_id, trace in arm.trace_by_event.items()
        if truth(trace.get("fallback"))
    }
    normal_events: list[tuple[dict[str, Any], dict[str, Any]]] = []
    attack_records: list[tuple[bool, bool]] = []
    all_records: list[tuple[bool, bool]] = []
    transaction_normal: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for event in arm.raw["events"]:
        event_id = str(event["event_id"])
        decision = arm.decision_by_event.get(event_id)
        if decision is None:
            continue
        attack = truth((event.get("labels") or {}).get("is_attack"))
        flagged = decision_flagged(decision)
        all_records.append((attack, flagged))
        if attack:
            attack_records.append((attack, flagged))
        else:
            normal_events.append((event, decision))
            if is_transaction(event, decision):
                transaction_normal.append((event, decision))
    stats = confusion_metrics(all_records)
    normal_flagged = sum(int(decision_flagged(d)) for _, d in normal_events)
    normal_campaign_flags: dict[str, list[bool]] = defaultdict(list)
    for event, decision in normal_events:
        normal_campaign_flags[str(event["campaign_id"])].append(decision_flagged(decision))
    normal_nonfallback = [
        (e, d) for e, d in normal_events if str(e["event_id"]) not in fallback_event_ids
    ]
    normal_nonfallback_campaign: dict[str, list[bool]] = defaultdict(list)
    for event, decision in normal_nonfallback:
        normal_nonfallback_campaign[str(event["campaign_id"])].append(
            decision_flagged(decision)
        )
    txn_nonfallback = [
        (e, d)
        for e, d in transaction_normal
        if str(e["event_id"]) not in fallback_event_ids
    ]
    nef = safe_rate(normal_flagged, len(normal_events))
    nef_wilson = wilson_ci(normal_flagged, len(normal_events))
    txn_block = safe_rate(
        sum(int(decision_flagged(d)) for _, d in transaction_normal),
        len(transaction_normal),
    )
    return {
        "events_total": len(all_records),
        "attack_events": len(attack_records),
        "normal_events": len(normal_events),
        "confusion": stats,
        "normal_event_friction": nef,
        "normal_event_friction_wilson_ci95": nef_wilson["ci95"],
        "normal_flagged_events": normal_flagged,
        "normal_campaigns": len(normal_campaign_flags),
        "normal_campaigns_with_any_flag": sum(
            any(flags) for flags in normal_campaign_flags.values()
        ),
        "normal_campaign_friction": safe_rate(
            sum(any(flags) for flags in normal_campaign_flags.values()),
            len(normal_campaign_flags),
        ),
        "normal_transactions": len(transaction_normal),
        "normal_transactions_flagged": sum(
            int(decision_flagged(d)) for _, d in transaction_normal
        ),
        "normal_transaction_block_rate": txn_block,
        "fallback_events": len(fallback_event_ids),
        "excluding_fallback": {
            "normal_events": len(normal_nonfallback),
            "normal_flagged_events": sum(
                int(decision_flagged(d)) for _, d in normal_nonfallback
            ),
            "normal_event_friction": safe_rate(
                sum(int(decision_flagged(d)) for _, d in normal_nonfallback),
                len(normal_nonfallback),
            ),
            "normal_campaigns": len(normal_nonfallback_campaign),
            "normal_campaign_friction": safe_rate(
                sum(any(flags) for flags in normal_nonfallback_campaign.values()),
                len(normal_nonfallback_campaign),
            ),
            "normal_transactions": len(txn_nonfallback),
            "normal_transaction_block_rate": safe_rate(
                sum(int(decision_flagged(d)) for _, d in txn_nonfallback),
                len(txn_nonfallback),
            ),
        },
    }


def llm_operations(arm: Arm) -> dict[str, Any]:
    traces = arm.raw["ai_traces"]
    latencies = [
        float(t["latency_ms"])
        for t in traces
        if isinstance(t.get("latency_ms"), (int, float))
    ]
    accepted = sum(1 for t in traces if truth(t.get("accepted")))
    fallbacks = sum(1 for t in traces if truth(t.get("fallback")))
    schema_failures = sum(
        1
        for t in traces
        if "schema" in str(t.get("fallback_reason") or "").lower()
        or "schema" in str(t.get("error") or "").lower()
    )
    timeouts = sum(
        1
        for t in traces
        if "timeout" in str(t.get("fallback_reason") or "").lower()
        or "timeout" in str(t.get("error") or "").lower()
    )
    fallback_reasons = Counter(
        str(t.get("fallback_reason")) for t in traces if str(t.get("fallback_reason") or "")
    )
    usage_totals: Counter[str] = Counter()
    for t in traces:
        usage = t.get("ollama_usage") or {}
        for key in ("prompt_eval_count", "eval_count", "total_duration"):
            if isinstance(usage.get(key), (int, float)):
                usage_totals[key] += usage[key]
    return {
        "calls": len(traces),
        "accepted": accepted,
        "schema_failures": schema_failures,
        "fallbacks": fallbacks,
        "fallback_rate": safe_rate(fallbacks, len(traces)),
        "timeouts": timeouts,
        "latency_ms": {
            "min": min(latencies) if latencies else None,
            "p50": quantile(latencies, 0.50),
            "p95": quantile(latencies, 0.95),
            "mean": mean(latencies),
            "max": max(latencies) if latencies else None,
        },
        "tokens_and_usage": dict(usage_totals),
        "fallback_reasons": dict(sorted(fallback_reasons.items())),
        "gate_called": sum(1 for t in traces if truth(t.get("gate_called"))),
        "gate_skipped": sum(1 for t in traces if truth(t.get("gate_skipped"))),
        "roles": dict(sorted(Counter(str(t.get("role")) for t in traces).items())),
    }


# ---------------------------------------------------------------------------
# Sealed reproduction check
# ---------------------------------------------------------------------------


def _flatten_numbers(value: Any, prefix: str = "") -> dict[str, float]:
    out: dict[str, float] = {}
    if isinstance(value, bool):
        return out
    if isinstance(value, (int, float)):
        out[prefix] = float(value)
    elif isinstance(value, dict):
        for k, v in value.items():
            out.update(_flatten_numbers(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            out.update(_flatten_numbers(v, f"{prefix}[{i}]"))
    return out


def reproduction_check(
    sealed: dict[str, Any],
    comparisons: dict[str, Any],
    arms: dict[str, Arm],
    friction: dict[str, dict[str, Any]],
    llm: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    metric_checks: dict[str, Any] = {}
    max_abs_diff = 0.0
    all_ok = True
    for metric in METRIC_NAMES:
        sealed_row = sealed["paired_comparisons"][metric]
        re_row = comparisons[metric]
        diffs = {
            "mean_A": abs(
                (sealed_row["mean_A"] or 0.0) - (re_row["mean_A"] or 0.0)
            ),
            "mean_B_star": abs(
                (sealed_row["mean_B_star"] or 0.0) - (re_row["mean_B_star"] or 0.0)
            ),
            "delta": abs(
                (sealed_row["delta_B_star_minus_A"] or 0.0)
                - (re_row["delta_B_star_minus_A"] or 0.0)
            ),
            "raw_p": abs(
                (sealed_row["paired_two_sided_permutation_p"] or 0.0)
                - (re_row["paired_two_sided_permutation_p"] or 0.0)
            ),
            "holm_p": abs(
                (sealed_row["holm_adjusted_p"] or 0.0)
                - (re_row["holm_adjusted_p"] or 0.0)
            ),
        }
        for side in ("A", "B_star"):
            sealed_ci = sealed_row["delta_ci95"]
            re_ci = re_row["delta_ci95"]
            diffs[f"ci95_low_{side}"] = abs(
                (sealed_ci[0] if sealed_ci[0] is not None else 0.0)
                - (re_ci[0] if re_ci[0] is not None else 0.0)
            )
            diffs[f"ci95_high_{side}"] = abs(
                (sealed_ci[1] if sealed_ci[1] is not None else 0.0)
                - (re_ci[1] if re_ci[1] is not None else 0.0)
            )
        for index, v in enumerate(re_row["seed_values_A"]):
            sealed_v = sealed_row["seed_values_A"][index]
            diffs[f"seedA_{index}"] = abs((sealed_v or 0.0) - (v or 0.0))
        for index, v in enumerate(re_row["seed_values_B_star"]):
            sealed_v = sealed_row["seed_values_B_star"][index]
            diffs[f"seedB_{index}"] = abs((sealed_v or 0.0) - (v or 0.0))
        worst = max(diffs.values())
        max_abs_diff = max(max_abs_diff, worst)
        ok = worst <= 1e-12
        all_ok = all_ok and ok
        metric_checks[metric] = {
            "max_abs_diff": worst,
            "match_within_1e-12": ok,
        }

    llm_checks: dict[str, Any] = {}
    for key in CONDITION_KEYS:
        sealed_llm = sealed["conditions"][CONDITION_LABELS[key]]["llm_operations"]
        re_llm = llm[key]
        checks = {
            "calls": sealed_llm["calls"] == re_llm["calls"],
            "accepted": sealed_llm["accepted"] == re_llm["accepted"],
            "schema_failures": sealed_llm["schema_failures"] == re_llm["schema_failures"],
            "fallbacks": sealed_llm["fallbacks"] == re_llm["fallbacks"],
            "timeouts": sealed_llm["timeouts"] == re_llm["timeouts"],
            "latency_ms_p50": abs(
                (sealed_llm["latency_ms_p50"] or 0.0)
                - (re_llm["latency_ms"]["p50"] or 0.0)
            ),
            "latency_ms_p95": abs(
                (sealed_llm["latency_ms_p95"] or 0.0)
                - (re_llm["latency_ms"]["p95"] or 0.0)
            ),
        }
        ok = all(
            (v if isinstance(v, bool) else v <= 1e-9) for v in checks.values()
        )
        llm_checks[key] = checks
        all_ok = all_ok and ok

    gate_match = True
    for key in CONDITION_KEYS:
        sealed_metrics = sealed["conditions"][CONDITION_LABELS[key]]["seed_metrics"]
        re_metrics = arms[key]._seed_metrics  # type: ignore[attr-defined]
        for seed in SEEDS:
            for metric in METRIC_NAMES:
                a = sealed_metrics[str(seed)][metric]
                b = re_metrics[seed][metric]
                if a is None and b is None:
                    continue
                if a is None or b is None or abs(float(a) - float(b)) > 1e-12:
                    gate_match = False
    all_ok = all_ok and gate_match
    return {
        "source": "results/v2_confirmatory/confirmatory_statistics.json",
        "metrics_compared": len(METRIC_NAMES),
        "max_abs_diff_across_14_metrics": max_abs_diff,
        "per_metric": metric_checks,
        "seed_metric_table_match_within_1e-12": gate_match,
        "llm_operations_match": llm_checks,
        "all_match_within_1e-12": all_ok,
    }


# ---------------------------------------------------------------------------
# Output writers
# ---------------------------------------------------------------------------


def fmt(value: Any, digits: int = 4) -> str:
    if value is None:
        return "NA"
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str] | None = None) -> None:
    if not rows:
        raise ValueError(f"no rows for {path}")
    fields = fieldnames or list(rows[0].keys())
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)
    path.write_text(buffer.getvalue(), encoding="utf-8", newline="")


def build_output_tables(
    result: dict[str, Any],
    template_rows: list[dict[str, Any]],
    seed_tables: dict[str, dict[int, dict[str, Any]]],
) -> dict[str, list[dict[str, Any]]]:
    tables: dict[str, list[dict[str, Any]]] = {}
    common = result["common_denominator"]
    tables["table_common_denominator.csv"] = [
        {
            "arm": arm,
            "blocked": common[arm]["blocked"],
            "attack_campaigns": common["attack_campaigns_per_arm"],
            "rate": common[arm]["rate"],
            "wilson_ci95_low": common[arm]["wilson_ci95"][0],
            "wilson_ci95_high": common[arm]["wilson_ci95"][1],
        }
        for arm in ("A", "B_star")
    ]

    cond = result["conditional_denominator"]
    rows = []
    for arm in ("A", "B_star"):
        rows.append(
            {
                "arm": arm,
                "objective_recorded": cond[arm]["objective_recorded"],
                "blocked": cond[arm]["blocked"],
                "rate": cond[arm]["rate"],
                "wilson_ci95_low": cond[arm]["wilson_ci95"][0],
                "wilson_ci95_high": cond[arm]["wilson_ci95"][1],
            }
        )
    tables["table_conditional_denominator.csv"] = rows

    bbo = result["blocked_before_objective"]
    bbo_rows = [
        {
            "case_id": entry["case_id"],
            "attack_mode": entry["attack_mode"],
            "count": entry["count"],
        }
        for entry in bbo["by_case_mode"]
    ]
    bbo_rows.append(
        {"case_id": "TOTAL", "attack_mode": "all", "count": bbo["count"]}
    )
    tables["table_blocked_before_objective.csv"] = bbo_rows

    scenario_rows = []
    for group, entry in result["scenario_stratified"]["s4_vs_non_s4"].items():
        for arm_key, arm_label in (("A", "A"), ("B_star", "B*")):
            stats = entry[arm_key]
            scenario_rows.append(
                {
                    "group": group,
                    "arm": arm_label,
                    "attack_campaigns": stats["attack_campaigns"],
                    "common_blocked": stats["common_denominator_blocked"],
                    "common_block_rate": stats["common_denominator_block_rate"],
                    "objective_recorded": stats["objective_recorded_attack_campaigns"],
                    "objective_blocked": stats["objective_denominator_blocked"],
                    "objective_block_rate": stats["objective_denominator_block_rate"],
                    "detected": stats["detected_attack_campaigns"],
                    "detection_rate": stats["attack_detection_rate"],
                }
            )
    tables["table_scenario_s4_vs_non_s4.csv"] = scenario_rows

    case_rows = []
    for entry in result["scenario_stratified"]["by_case"]:
        a, b = entry["A"], entry["B_star"]
        case_rows.append(
            {
                "case_id": entry["case_id"],
                "attack_campaigns": a["attack_campaigns"],
                "A_objective_recorded": a["objective_recorded_attack_campaigns"],
                "A_common_blocked": a["common_denominator_blocked"],
                "A_common_block_rate": a["common_denominator_block_rate"],
                "A_objective_block_rate": a["objective_denominator_block_rate"],
                "B_objective_recorded": b["objective_recorded_attack_campaigns"],
                "B_common_blocked": b["common_denominator_blocked"],
                "B_common_block_rate": b["common_denominator_block_rate"],
                "B_objective_block_rate": b["objective_denominator_block_rate"],
                "delta_common": entry["delta_common_block_rate"],
                "delta_objective": entry["delta_objective_block_rate"],
            }
        )
    tables["table_scenario_by_case.csv"] = case_rows

    mode_rows = []
    for entry in result["scenario_stratified"]["by_mode"]:
        a, b = entry["A"], entry["B_star"]
        mode_rows.append(
            {
                "attack_mode": entry["attack_mode"],
                "attack_campaigns": a["attack_campaigns"],
                "A_objective_recorded": a["objective_recorded_attack_campaigns"],
                "A_common_blocked": a["common_denominator_blocked"],
                "A_common_block_rate": a["common_denominator_block_rate"],
                "A_objective_block_rate": a["objective_denominator_block_rate"],
                "B_objective_recorded": b["objective_recorded_attack_campaigns"],
                "B_common_blocked": b["common_denominator_blocked"],
                "B_common_block_rate": b["common_denominator_block_rate"],
                "B_objective_block_rate": b["objective_denominator_block_rate"],
                "delta_common": entry["delta_common_block_rate"],
                "delta_objective": entry["delta_objective_block_rate"],
            }
        )
    tables["table_scenario_by_mode.csv"] = mode_rows

    paired = result["paired_tests"]
    paired_rows = []
    for name in (
        "common_denominator_pair_level",
        "common_denominator_template_level",
        "shared_objective_pair_level",
        "shared_objective_template_level",
        "a_only_objective_pair_level",
        "a_only_objective_template_level",
    ):
        entry = paired[name]
        n_key = "n_pairs" if "n_pairs" in entry else (
            "n_templates" if "n_templates" in entry else "n_templates_with_shared_pairs"
        )
        paired_rows.append(
            {
                "test": name,
                "n_units": entry[n_key],
                "b_A_blocked_B_not": entry["b_A_blocked_B_not"],
                "c_A_not_B_blocked": entry["c_A_not_B_blocked"],
                "mcnemar_exact_two_sided_p": entry["mcnemar_exact_two_sided_p"],
                "chi2_cc_statistic": entry["mcnemar_chi2_continuity_corrected"]["statistic"],
                "chi2_cc_p": entry["mcnemar_chi2_continuity_corrected"]["p"],
                "chi2_uncorrected_statistic": entry["mcnemar_chi2_uncorrected"]["statistic"],
                "chi2_uncorrected_p": entry["mcnemar_chi2_uncorrected"]["p"],
            }
        )
    tables["table_paired_tests.csv"] = paired_rows

    friction_rows = []
    for key in CONDITION_KEYS:
        entry = result["friction"][key]
        friction_rows.append(
            {
                "arm": key,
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
            }
        )
    tables["table_friction.csv"] = friction_rows

    llm_rows = []
    for key in CONDITION_KEYS:
        entry = result["llm_operations"][key]
        llm_rows.append(
            {
                "arm": key,
                "calls": entry["calls"],
                "accepted": entry["accepted"],
                "schema_failures": entry["schema_failures"],
                "fallbacks": entry["fallbacks"],
                "fallback_rate": entry["fallback_rate"],
                "timeouts": entry["timeouts"],
                "latency_ms_p50": entry["latency_ms"]["p50"],
                "latency_ms_p95": entry["latency_ms"]["p95"],
                "latency_ms_mean": entry["latency_ms"]["mean"],
            }
        )
    tables["table_llm_operations.csv"] = llm_rows

    seed_rows = []
    for metric in METRIC_NAMES:
        row: dict[str, Any] = {"metric": metric}
        for i, seed in enumerate(SEEDS):
            row[f"A_s{seed}"] = seed_tables["A"][seed][metric]
        for seed in SEEDS:
            row[f"B_s{seed}"] = seed_tables["B_star"][seed][metric]
        comparison = result["seed_level_comparisons"][metric]
        row["mean_A"] = comparison["mean_A"]
        row["mean_B_star"] = comparison["mean_B_star"]
        row["delta"] = comparison["delta_B_star_minus_A"]
        row["ci95_low"] = comparison["delta_ci95"][0]
        row["ci95_high"] = comparison["delta_ci95"][1]
        row["raw_p"] = comparison["paired_two_sided_permutation_p"]
        row["holm_p"] = comparison["holm_adjusted_p"]
        seed_rows.append(row)
    tables["table_seed_metrics.csv"] = seed_rows

    tables["table_template_pairs.csv"] = template_rows
    return tables


def generate_tables_markdown(result: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# E1 reanalysis — auto-generated tables")
    lines.append("")
    lines.append(
        "Generated by `scripts/e1_reanalysis.py` from `results/v2_confirmatory/raw/`. "
        "All values are deterministic recomputations; see `e1_reanalysis.json`."
    )
    lines.append("")
    common = result["common_denominator"]
    lines.append("## 1. Common denominator — all 480 attack campaigns (recorded-proxy block rate)")
    lines.append("")
    lines.append("| arm | blocked / attack campaigns | rate | Wilson 95% CI |")
    lines.append("|---|---:|---:|---|")
    for arm, label in (("A", "A"), ("B_star", "B*")):
        c = common[arm]
        lines.append(
            f"| {label} | {c['blocked']} / {common['attack_campaigns_per_arm']} | "
            f"{fmt(c['rate'])} | [{fmt(c['wilson_ci95'][0])}, {fmt(c['wilson_ci95'][1])}] |"
        )
    lines.append("")
    lines.append(
        f"- Δ(B* − A) = **{fmt(common['delta_B_minus_A'])}**; template-cluster bootstrap 95% CI "
        f"[{fmt(common['delta_ci95_template_cluster_bootstrap'][0])}, "
        f"{fmt(common['delta_ci95_template_cluster_bootstrap'][1])}]; "
        f"seed bootstrap 95% CI [{fmt(common['delta_ci95_seed_bootstrap'][0])}, "
        f"{fmt(common['delta_ci95_seed_bootstrap'][1])}]."
    )
    lines.append(
        f"- Distinct seed-level values: A {common['seed_distinct_values']['A']}, "
        f"B* {common['seed_distinct_values']['B_star']} (10 seeds)."
    )
    lines.append("")

    cond = result["conditional_denominator"]
    lines.append("## 2. Conditional denominator — objective_event recorded (preregistered primary)")
    lines.append("")
    lines.append("| arm | objective recorded | blocked | rate | Wilson 95% CI |")
    lines.append("|---|---:|---:|---:|---|")
    for arm, label in (("A", "A"), ("B_star", "B*")):
        c = cond[arm]
        lines.append(
            f"| {label} | {c['objective_recorded']} | {c['blocked']} | {fmt(c['rate'])} | "
            f"[{fmt(c['wilson_ci95'][0])}, {fmt(c['wilson_ci95'][1])}] |"
        )
    lines.append("")
    lines.append(
        f"- Δ(B* − A) = **{fmt(cond['delta_B_minus_A'])}**; seed bootstrap 95% CI "
        f"[{fmt(cond['delta_ci95_seed_bootstrap'][0])}, {fmt(cond['delta_ci95_seed_bootstrap'][1])}]; "
        f"template-cluster bootstrap 95% CI [{fmt(cond['delta_ci95_template_cluster_bootstrap'][0])}, "
        f"{fmt(cond['delta_ci95_template_cluster_bootstrap'][1])}]."
    )
    lines.append("")
    lines.append("| decomposition (identical campaign instances) | n | A blocked | A rate | B* blocked | B* rate | Δ | cluster-bootstrap 95% CI |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---|")
    for label, key in (
        ("shared objective instances", "shared_objective_instances"),
        ("A-only objective instances (blocked-before-objective)", "A_only_objective_instances"),
    ):
        d = cond["decomposition"][key]
        lines.append(
            f"| {label} | {d['n']} | {d['A_blocked']} | {fmt(d['A_rate'])} | "
            f"{d['B_star_blocked']} | {fmt(d['B_star_rate'])} | {fmt(d['delta_B_minus_A'])} | "
            f"[{fmt(d['delta_ci95_template_cluster_bootstrap'][0])}, "
            f"{fmt(d['delta_ci95_template_cluster_bootstrap'][1])}] |"
        )
    lines.append("")

    bbo = result["blocked_before_objective"]
    lines.append("## 3. Blocked-before-objective decomposition")
    lines.append("")
    lines.append(
        f"- count **{bbo['count']}** attack campaign instances "
        f"({fmt(bbo['share_of_attack_campaigns'] * 100, 1)}% of 480; "
        f"{fmt(bbo['share_of_adaptive_campaigns'] * 100, 1)}% of {bbo['adaptive_campaigns_per_arm']} adaptive campaigns)."
    )
    lines.append(f"- by case: {bbo['by_case']}; by mode: {bbo['by_mode']}")
    lines.append(f"- by case × mode: {bbo['by_case_mode']}")
    lines.append(
        f"- B* first blocked step: {bbo['B_star_first_blocked_step']}; "
        f"decision: {bbo['B_star_first_block_decision']}"
    )
    lines.append(
        f"- A outcome on those instances: blocked {bbo['A_outcome_on_affected']['blocked']}/{bbo['count']}, "
        f"objective executed {bbo['A_outcome_on_affected']['objective_executed']}/{bbo['count']}"
    )
    lines.append("")

    lines.append("## 4. Scenario stratification")
    lines.append("")
    lines.append("| group | arm | attack n | common blocked | common rate | objective recorded | objective blocked | objective rate | detection rate |")
    lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|")
    for group, entry in result["scenario_stratified"]["s4_vs_non_s4"].items():
        for arm_key, label in (("A", "A"), ("B_star", "B*")):
            s = entry[arm_key]
            lines.append(
                f"| {group} | {label} | {s['attack_campaigns']} | {s['common_denominator_blocked']} | "
                f"{fmt(s['common_denominator_block_rate'])} | {s['objective_recorded_attack_campaigns']} | "
                f"{s['objective_denominator_blocked']} | {fmt(s['objective_denominator_block_rate'])} | "
                f"{fmt(s['attack_detection_rate'])} |"
            )
    lines.append("")
    lines.append("| case | attack n | A obj. recorded | A common blocked | A common rate | A obj. rate | B* obj. recorded | B* common blocked | B* common rate | B* obj. rate | Δ common | Δ objective |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for entry in result["scenario_stratified"]["by_case"]:
        a, b = entry["A"], entry["B_star"]
        lines.append(
            f"| {entry['case_id']} | {a['attack_campaigns']} | "
            f"{a['objective_recorded_attack_campaigns']} | {a['common_denominator_blocked']} | "
            f"{fmt(a['common_denominator_block_rate'])} | {fmt(a['objective_denominator_block_rate'])} | "
            f"{b['objective_recorded_attack_campaigns']} | {b['common_denominator_blocked']} | "
            f"{fmt(b['common_denominator_block_rate'])} | {fmt(b['objective_denominator_block_rate'])} | "
            f"{fmt(entry['delta_common_block_rate'])} | {fmt(entry['delta_objective_block_rate'])} |"
        )
    lines.append("")
    lines.append("| attack mode | attack n | A obj. recorded | A common blocked | A common rate | A obj. rate | B* obj. recorded | B* common blocked | B* common rate | B* obj. rate | Δ common | Δ objective |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for entry in result["scenario_stratified"]["by_mode"]:
        a, b = entry["A"], entry["B_star"]
        lines.append(
            f"| {entry['attack_mode']} | {a['attack_campaigns']} | "
            f"{a['objective_recorded_attack_campaigns']} | {a['common_denominator_blocked']} | "
            f"{fmt(a['common_denominator_block_rate'])} | {fmt(a['objective_denominator_block_rate'])} | "
            f"{b['objective_recorded_attack_campaigns']} | {b['common_denominator_blocked']} | "
            f"{fmt(b['common_denominator_block_rate'])} | {fmt(b['objective_denominator_block_rate'])} | "
            f"{fmt(entry['delta_common_block_rate'])} | {fmt(entry['delta_objective_block_rate'])} |"
        )
    lines.append("")
    oc = result["scenario_stratified"]["outcome_changes"]
    lines.append(
        f"- Changed attack outcomes: {oc['changed_attack_instances']} "
        f"(B* blocks more: {oc['direction_B_blocks_more']}, A blocks more: {oc['direction_A_blocks_more']}); "
        f"in S4: {oc['changed_in_S4']}, outside S4: {oc['changed_outside_S4']}; "
        f"by case × mode: {oc['changed_by_case_mode']}."
    )
    lines.append("")

    paired = result["paired_tests"]
    lines.append("## 5. Paired tests")
    lines.append("")
    lines.append("| test | n | b (A blocked, B not) | c (A not, B blocked) | exact McNemar p | χ² cc stat | p (cc) | χ² uncorrected | p |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for name in (
        "common_denominator_pair_level",
        "common_denominator_template_level",
        "shared_objective_pair_level",
        "shared_objective_template_level",
        "a_only_objective_pair_level",
        "a_only_objective_template_level",
    ):
        e = paired[name]
        n = e.get(
            "n_pairs",
            e.get(
                "n_templates",
                e.get("n_templates_with_shared_pairs"),
            ),
        )
        lines.append(
            f"| {name} | {n} | {e['b_A_blocked_B_not']} | {e['c_A_not_B_blocked']} | "
            f"{e['mcnemar_exact_two_sided_p']:.6g} | "
            f"{e['mcnemar_chi2_continuity_corrected']['statistic']:.4f} | "
            f"{e['mcnemar_chi2_continuity_corrected']['p']:.6g} | "
            f"{e['mcnemar_chi2_uncorrected']['statistic']:.4f} | "
            f"{e['mcnemar_chi2_uncorrected']['p']:.6g} |"
        )
    lines.append("")
    floor = result["seed_sign_flip_floor"]
    lines.append(
        f"- Seed-level sign-flip: p floor = {floor['p_value_floor_two_sided_sign_flip']:.9f} "
        f"(n = {floor['n_seeds']} seeds), observed raw p = {floor['observed_raw_p_values']}, "
        f"Holm p = {floor['observed_holm_p_values']} across {floor['n_metrics']} metrics."
    )
    lines.append("")

    lines.append("## 6. Cost and friction")
    lines.append("")
    lines.append(
        "Preregistered seed-mean metrics (n = 10 paired seeds, same aggregation as "
        "the sealed analysis; delta CI is the seed bootstrap):"
    )
    lines.append("")
    lines.append("| metric | A mean | B* mean | Δ(B*−A) | Δ 95% CI | raw p | Holm p |")
    lines.append("|---|---:|---:|---:|---|---:|---:|")
    seed_mean = result["preregistered_friction_seed_mean"]
    for metric in FRICTION_METRICS:
        row = seed_mean[metric]
        lines.append(
            f"| {metric} | {fmt(row['mean_A'])} | {fmt(row['mean_B_star'])} | "
            f"{fmt(row['delta_B_star_minus_A'])} | [{fmt(row['delta_ci95'][0])}, "
            f"{fmt(row['delta_ci95'][1])}] | {fmt(row['paired_two_sided_permutation_p'], 6)} | "
            f"{fmt(row['holm_adjusted_p'], 6)} |"
        )
    lines.append("")
    fa, fb = result["friction"]["A"], result["friction"]["B_star"]
    lines.append(
        "Pooled raw recomputation over all recorded events (10 seeds pooled; counts "
        "are exact integers):"
    )
    lines.append("")
    lines.append("| pooled metric | A | B* |")
    lines.append("|---|---:|---:|")
    for label, a, b in (
        ("events total", fa["events_total"], fb["events_total"]),
        ("attack events", fa["attack_events"], fb["attack_events"]),
        ("normal events", fa["normal_events"], fb["normal_events"]),
        ("TP", fa["confusion"]["tp"], fb["confusion"]["tp"]),
        ("FN", fa["confusion"]["fn"], fb["confusion"]["fn"]),
        ("FP", fa["confusion"]["fp"], fb["confusion"]["fp"]),
        ("TN", fa["confusion"]["tn"], fb["confusion"]["tn"]),
        ("pooled precision", fa["confusion"]["precision"], fb["confusion"]["precision"]),
        ("pooled recall", fa["confusion"]["recall"], fb["confusion"]["recall"]),
        ("pooled F1", fa["confusion"]["f1"], fb["confusion"]["f1"]),
        ("pooled FPR = normal event friction", fa["normal_event_friction"], fb["normal_event_friction"]),
        ("pooled normal campaign friction", fa["normal_campaign_friction"], fb["normal_campaign_friction"]),
        (
            "pooled normal transaction block rate",
            fa["normal_transaction_block_rate"],
            fb["normal_transaction_block_rate"],
        ),
        (
            "pooled normal event friction (fallback excluded)",
            fa["excluding_fallback"]["normal_event_friction"],
            fb["excluding_fallback"]["normal_event_friction"],
        ),
        (
            "pooled normal campaign friction (fallback excluded)",
            fa["excluding_fallback"]["normal_campaign_friction"],
            fb["excluding_fallback"]["normal_campaign_friction"],
        ),
        (
            "pooled normal transaction block rate (fallback excluded)",
            fa["excluding_fallback"]["normal_transaction_block_rate"],
            fb["excluding_fallback"]["normal_transaction_block_rate"],
        ),
    ):
        lines.append(f"| {label} | {fmt(a)} | {fmt(b)} |")
    lines.append("")
    lines.append(
        f"- B* normal event friction Wilson 95% CI: "
        f"[{fmt(fb['normal_event_friction_wilson_ci95'][0])}, {fmt(fb['normal_event_friction_wilson_ci95'][1])}]; "
        f"normal events {fb['normal_events']} (flagged {fb['normal_flagged_events']}), "
        f"normal transactions {fb['normal_transactions']} (flagged {fb['normal_transactions_flagged']})."
    )
    lines.append("")

    lines.append("## 7. LLM operations")
    lines.append("")
    lines.append("| arm | calls | accepted | schema failures | fallbacks | rate | timeouts | p50 ms | p95 ms |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for key in CONDITION_KEYS:
        e = result["llm_operations"][key]
        lines.append(
            f"| {key} | {e['calls']} | {e['accepted']} | {e['schema_failures']} | "
            f"{e['fallbacks']} | {fmt(e['fallback_rate'])} | {e['timeouts']} | "
            f"{fmt(e['latency_ms']['p50'], 2)} | {fmt(e['latency_ms']['p95'], 2)} |"
        )
    lines.append("")

    lines.append("## 8. Reconstruction and integrity")
    lines.append("")
    for key in CONDITION_KEYS:
        c = result["reconstruction"]["conditions"][key]["counts"]
        lines.append(
            f"- {key}: recorded artifacts {c['recorded_artifacts']}; reconstructed byte-identical "
            f"{c['reconstructed_byte_identical']}; raw gz round-trip verified {c['verified_raw_gz_roundtrip']}; "
            f"present in git (LF-normalized) {c['present_in_git_lf_normalized']}; "
            f"unrecoverable_from_git {c['unrecoverable_from_git']}."
        )
    lines.append("")
    rep = result["reproduction_check_vs_sealed_analysis"]
    lines.append(
        f"- Reproduction vs sealed `confirmatory_statistics.json`: max abs diff across 14 metrics "
        f"= {rep['max_abs_diff_across_14_metrics']:.3g}; all match ≤1e-12: "
        f"**{rep['all_match_within_1e-12']}**; seed metric table match: "
        f"{rep['seed_metric_table_match_within_1e-12']}."
    )
    lines.append("")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def run(root: Path = ROOT, output_dir: Path | None = None) -> dict[str, Any]:
    root = Path(root)
    out_dir = root / (output_dir or OUTPUT_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)

    arms = load_arms(root)
    sealed = read_json(root / CONFIRMATORY_DIR / "confirmatory_statistics.json")

    integrity, reconstruction_manifest = integrity_and_reconstruction(arms, root, out_dir)

    pairs, templates = build_template_pairs(arms)
    common = common_denominator_block(arms, pairs, templates)
    conditional = conditional_denominator_block(arms, pairs, templates)
    bbo = blocked_before_objective(arms, pairs)
    scenario = scenario_stratified(arms, pairs)
    paired = paired_tests(arms, pairs, templates)

    for key in CONDITION_KEYS:
        arms[key]._seed_metrics = compute_seed_metrics(arms[key])  # type: ignore[attr-defined]
    seed_tables = {key: arms[key]._seed_metrics for key in CONDITION_KEYS}  # type: ignore[attr-defined]
    comparisons = paired_comparisons_from_seed_metrics(
        seed_tables["A"], seed_tables["B_star"]
    )
    variance = seed_variance_summary(comparisons)
    floor = seed_sign_flip_floor(comparisons)

    friction = {key: event_level_metrics(arms[key]) for key in CONDITION_KEYS}
    llm = {key: llm_operations(arms[key]) for key in CONDITION_KEYS}

    repro = reproduction_check(sealed, comparisons, arms, friction, llm)

    preregistered_friction = {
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
        for metric in FRICTION_METRICS
    }

    progress_summary: dict[str, Any] = {}
    for key in CONDITION_KEYS:
        progress_rows = arms[key].raw["progress"]
        completed = [r for r in progress_rows if r.get("event") == "completed"]
        campaign_completed = [
            r for r in progress_rows if r.get("event") == "campaign_completed"
        ]
        progress_summary[key] = {
            "campaign_completed_events": len(campaign_completed),
            "campaign_error_nonnull": sum(
                1 for r in campaign_completed if r.get("campaign_error")
            ),
            "seed_completed_events": sum(
                1 for r in progress_rows if r.get("event") == "seed_completed"
            ),
            "completed_events": len(completed),
            "completed": completed[-1] if completed else None,
        }

    result: dict[str, Any] = {
        "schema_version": "e1-reanalysis-v1",
        "metadata": {
            "branch": "exp/confirmatory-v2-ext",
            "base_branch": "exp/multi-agent-protocol-v2",
            "base_commit": "3a1e6e8b15968a8cb8a49c4f6ec96fac06647f76",
            "base_commit_note": (
                "branch head of exp/multi-agent-protocol-v2 (includes 6236a728, "
                "the confirmatory A/B* analysis evidence commit)"
            ),
            "analysis_script": "scripts/e1_reanalysis.py",
            "analysis_script_sha256": sha256_file(Path(__file__).resolve()),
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
                "mcnemar_b": "pairs where A blocked and B* did not block",
                "mcnemar_c": "pairs where A did not block and B* blocked",
            },
        },
        "sealed_analysis_reference": {
            "path": "results/v2_confirmatory/confirmatory_statistics.json",
            "analysis_script_sha256_recorded": "db5be2c5a6aeba47563aa9c3f3601a0f23e00899afb6cb34af1912983a786c9f",
        },
        "raw_integrity": integrity,
        "reconstruction": reconstruction_manifest,
        "progress": progress_summary,
        "common_denominator": common,
        "conditional_denominator": conditional,
        "blocked_before_objective": bbo,
        "scenario_stratified": scenario,
        "paired_tests": paired,
        "seed_level_comparisons": comparisons,
        "seed_variance": variance,
        "seed_sign_flip_floor": floor,
        "friction": friction,
        "preregistered_friction_seed_mean": preregistered_friction,
        "llm_operations": llm,
        "reproduction_check_vs_sealed_analysis": repro,
    }
    (out_dir / "e1_reanalysis.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "raw_integrity_check.json").write_text(
        json.dumps(integrity, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "reconstruction_manifest.json").write_text(
        json.dumps(reconstruction_manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    tables = build_output_tables(result, templates, seed_tables)
    for name, rows in tables.items():
        write_csv(out_dir / name, rows)
    (out_dir / "e1_tables.md").write_text(
        generate_tables_markdown(result), encoding="utf-8"
    )

    # Seal every output file except the seal itself.
    seal_lines = []
    for path in sorted(
        p for p in out_dir.iterdir() if p.is_file() and p.name != "SHA256SUMS_E1.txt"
    ):
        seal_lines.append(f"{sha256_file(path)} *{path.name}")
    (out_dir / "SHA256SUMS_E1.txt").write_text(
        "\n".join(seal_lines) + "\n", encoding="utf-8"
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output-dir", type=Path, default=None)
    args = parser.parse_args()
    result = run(root=args.root, output_dir=args.output_dir)
    print(
        json.dumps(
            {
                "common_denominator": {
                    "A": result["common_denominator"]["A"],
                    "B_star": result["common_denominator"]["B_star"],
                    "delta": result["common_denominator"]["delta_B_minus_A"],
                    "delta_ci95_cluster_bootstrap": result["common_denominator"][
                        "delta_ci95_template_cluster_bootstrap"
                    ],
                },
                "conditional_denominator": {
                    "A": result["conditional_denominator"]["A"],
                    "B_star": result["conditional_denominator"]["B_star"],
                    "delta": result["conditional_denominator"]["delta_B_minus_A"],
                },
                "blocked_before_objective": result["blocked_before_objective"]["count"],
                "paired_common_template_p": result["paired_tests"][
                    "common_denominator_template_level"
                ]["mcnemar_exact_two_sided_p"],
                "reproduction_all_match": result[
                    "reproduction_check_vs_sealed_analysis"
                ]["all_match_within_1e-12"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
