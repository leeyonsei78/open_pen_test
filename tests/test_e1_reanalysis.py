"""Tests for the E1 reanalysis script (scripts/e1_reanalysis.py).

The tests load the script as a module, check the statistical helpers on known
inputs, and verify that the deterministic globals recomputed from raw logs
reproduce both the sealed confirmatory analysis and the sealed SHA-256 hashes
of the artifacts that were reconstructed from raw.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "results" / "e1_reanalysis"


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "e1_reanalysis", ROOT / "scripts" / "e1_reanalysis.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


e1 = _load_module()


@pytest.fixture(scope="module")
def arms():
    return e1.load_arms(ROOT)


@pytest.fixture(scope="module")
def sealed():
    return e1.read_json(ROOT / "results" / "v2_confirmatory" / "confirmatory_statistics.json")


@pytest.fixture(scope="module")
def pairs_and_templates(arms):
    return e1.build_template_pairs(arms)


@pytest.fixture(scope="module")
def common(arms, pairs_and_templates):
    pairs, templates = pairs_and_templates
    return e1.common_denominator_block(arms, pairs, templates)


@pytest.fixture(scope="module")
def conditional(arms, pairs_and_templates):
    pairs, templates = pairs_and_templates
    return e1.conditional_denominator_block(arms, pairs, templates)


@pytest.fixture(scope="module")
def bbo(arms, pairs_and_templates):
    pairs, _ = pairs_and_templates
    return e1.blocked_before_objective(arms, pairs)


@pytest.fixture(scope="module")
def paired(arms, pairs_and_templates):
    pairs, templates = pairs_and_templates
    return e1.paired_tests(arms, pairs, templates)


@pytest.fixture(scope="module")
def scenario(arms, pairs_and_templates):
    pairs, _ = pairs_and_templates
    return e1.scenario_stratified(arms, pairs)


# ---------------------------------------------------------------------------
# Statistical helpers
# ---------------------------------------------------------------------------


def test_wilson_ci_values():
    ci0 = e1.wilson_ci(0, 100)
    assert ci0["estimate"] == 0.0
    assert ci0["ci95"][0] == pytest.approx(0.0, abs=1e-12)
    assert abs(ci0["ci95"][1] - 0.036993) < 1e-4

    ci_all = e1.wilson_ci(480, 480)
    assert ci_all["estimate"] == 1.0
    assert ci_all["ci95"][1] == 1.0
    assert abs(ci_all["ci95"][0] - 0.99206) < 1e-4

    ci = e1.wilson_ci(420, 480)
    assert ci["estimate"] == pytest.approx(0.875)
    assert ci["ci95"][0] < ci["estimate"] < ci["ci95"][1]

    empty = e1.wilson_ci(0, 0)
    assert empty["estimate"] is None
    assert empty["ci95"] == [None, None]


def test_mcnemar_exact_and_chi_square():
    # 0 vs 6 discordant templates: exact two-sided = 2 * 0.5**6
    assert e1.mcnemar_exact_two_sided(0, 6) == pytest.approx(0.03125)
    assert e1.mcnemar_exact_two_sided(0, 3) == pytest.approx(0.25)
    assert e1.mcnemar_exact_two_sided(0, 60) == pytest.approx(2.0**-59)
    assert e1.mcnemar_exact_two_sided(5, 5) == pytest.approx(1.0)
    assert e1.mcnemar_exact_two_sided(0, 0) == pytest.approx(1.0)

    cc = e1.mcnemar_chi2(0, 6, continuity=True)
    assert cc["statistic"] == pytest.approx(25.0 / 6.0)
    assert cc["p"] == pytest.approx(0.04122683333716368, rel=1e-12)
    uncorrected = e1.mcnemar_chi2(0, 6, continuity=False)
    assert uncorrected["statistic"] == pytest.approx(6.0)
    assert uncorrected["p"] == pytest.approx(0.01430587843542963, rel=1e-12)
    assert e1.mcnemar_chi2(0, 0)["p"] == 1.0


def test_holm_adjust_known_and_ties():
    adjusted = e1.holm_adjust({"m1": 0.001, "m2": 0.004, "m3": 0.5})
    assert adjusted["m1"] == pytest.approx(0.003)
    assert adjusted["m2"] == pytest.approx(0.008)
    assert adjusted["m3"] == pytest.approx(0.5)
    ties = e1.holm_adjust({f"m{i}": 0.001953125 for i in range(14)})
    assert all(v == pytest.approx(0.02734375) for v in ties.values())


def test_sign_flip_pvalue_is_exact_and_has_floor():
    floor = e1.paired_permutation_pvalue([0.125] * 10)
    assert floor == pytest.approx(2.0 / 2**10)
    assert e1.paired_permutation_pvalue([0.0] * 10) == pytest.approx(1.0)
    mixed = e1.paired_permutation_pvalue([0.2, -0.2])
    assert mixed == pytest.approx(1.0)


def test_cluster_bootstrap_is_deterministic():
    clusters = [
        [{"a": 0, "b": 1}] * 10
        for _ in range(3)
    ] + [[{"a": 1, "b": 1}] * 10 for _ in range(45)]

    def statistic(obs):
        if not obs:
            return None
        return (sum(o["b"] for o in obs) - sum(o["a"] for o in obs)) / len(obs)

    first = e1.cluster_bootstrap_ci(clusters, statistic, seed=7, replicates=500)
    second = e1.cluster_bootstrap_ci(clusters, statistic, seed=7, replicates=500)
    assert first == second
    assert first["valid"] == 500
    assert first["ci95"][0] <= first["mean"] <= first["ci95"][1]
    # point estimate over the 480 pairs is 30/480 = 0.0625
    assert first["mean"] == pytest.approx(0.0625, abs=0.02)
    assert 0.0 <= first["ci95"][0] <= first["ci95"][1] <= 1.0


def test_quantile_linear_interpolation():
    assert e1.quantile([1.0, 2.0, 3.0, 4.0], 0.5) == pytest.approx(2.5)
    assert e1.quantile([5.0], 0.95) == 5.0
    assert e1.quantile([], 0.5) is None


def test_template_of_strips_seed_suffix():
    assert e1.template_of("cmp_s4-adaptive_0000_s11") == "cmp_s4-adaptive_0000"
    assert e1.template_of("cmp_s7-bypass-bypass_0002_s20") == "cmp_s7-bypass-bypass_0002"
    assert e1.seed_of("cmp_s4-adaptive_0000_s11") == 11


# ---------------------------------------------------------------------------
# Reconstruction against sealed SHA-256 hashes
# ---------------------------------------------------------------------------


def test_reconstructed_artifacts_match_sealed_sha256(arms, sealed):
    for key in e1.CONDITION_KEYS:
        arm = arms[key]
        sums = arm.sums
        assert len(arm.rows) == 720
        campaigns = e1.serialize_campaigns(arm.rows)
        assert e1.sha256_bytes(campaigns) == sums["campaigns.csv"]

        run_config = e1.run_config_for_arm(key, ROOT)
        assert "_exit_code" not in run_config
        assert e1.sha256_bytes(e1.serialize_json_pretty(run_config)) == sums["run_config.json"]

        topology = e1.serialize_json_pretty(e1.topology_manifest())
        assert e1.sha256_bytes(topology) == sums["service_topology.json"]

        summary = e1.reconstruct_summary(arm, run_config)
        assert e1.sha256_bytes(e1.serialize_json_pretty(summary)) == sums["summary.json"]

        # run_config recovered from sealed statistics equals the sealed object minus _exit_code
        sealed_rc = dict(sealed["conditions"][arm.label]["run_config"])
        sealed_rc.pop("_exit_code", None)
        assert run_config == sealed_rc


def test_reconstruction_manifest_statuses(arms):
    integrity, manifest = e1.integrity_and_reconstruction(arms, ROOT, OUT_DIR)
    for key in e1.CONDITION_KEYS:
        cond = manifest["conditions"][key]
        assert cond["counts"]["recorded_artifacts"] == 13
        assert cond["counts"]["reconstructed_byte_identical"] == 4
        assert cond["counts"]["verified_raw_gz_roundtrip"] == 6
        assert cond["counts"]["present_in_git_lf_normalized"] == 1
        assert cond["counts"]["unrecoverable_from_git"] == 2
        by_name = {a["artifact"]: a for a in cond["artifacts"]}
        for name in ("campaigns.csv", "summary.json", "run_config.json", "service_topology.json"):
            assert by_name[name]["recovery"] == "reconstructed_byte_identical"
            assert by_name[name]["match"] is True
        assert by_name["container.log"]["recovery"] == "unrecoverable_from_git"
        assert by_name["container.rm.log"]["recovery"] == "unrecoverable_from_git"
        assert by_name["exit_code.json"]["recovery"] == "present_in_git_lf_normalized"
        assert by_name["exit_code.json"]["match"] is True
        assert integrity["conditions"][key]["raw_round_trip_all_match"] is True
        assert integrity["conditions"][key]["exit_code"]["crlf_restored_matches"] is True


def test_committed_reconstructed_files_match_seal(arms):
    for key in e1.CONDITION_KEYS:
        arm = arms[key]
        for artifact, filename in e1.RECONSTRUCTED_ARTIFACTS[key].items():
            path = OUT_DIR / filename
            assert path.exists(), path
            assert e1.sha256_file(path) == arm.sums[artifact]


def test_sha256sums_e1_seal_is_valid():
    seal = OUT_DIR / "SHA256SUMS_E1.txt"
    lines = [line for line in seal.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert lines
    listed = set()
    for line in lines:
        digest, _, name = line.partition(" ")
        name = name.lstrip("*")
        listed.add(name)
        assert e1.sha256_file(OUT_DIR / name) == digest
    actual = {
        path.name
        for path in OUT_DIR.iterdir()
        if path.is_file() and path.name != "SHA256SUMS_E1.txt"
    }
    assert listed == actual


# ---------------------------------------------------------------------------
# Campaign-level facts
# ---------------------------------------------------------------------------


def test_campaign_frame_counts(arms):
    a, b = arms["A"], arms["B_star"]
    for arm in (a, b):
        assert len(arm.rows) == 720
        assert len(arm.attack_rows) == 480
        assert len(arm.normal_rows) == 240
        assert {e1.seed_of(r["campaign_id"]) for r in arm.rows} == set(e1.SEEDS)
        assert all(r["error"] is None for r in arm.rows)
        assert len(arm.objective_ids) > 0
    assert len(a.objective_ids) == 270
    assert len(b.objective_ids) == 210
    assert sum(1 for r in a.attack_rows if r["blocked"]) == 420
    assert sum(1 for r in b.attack_rows if r["blocked"]) == 480
    assert sum(1 for r in a.attack_rows if r["detected"]) == 450
    assert sum(1 for r in b.attack_rows if r["detected"]) == 480
    # fuzzer campaigns never record an objective_event
    assert not any(
        r["campaign_id"] in a.objective_ids
        for r in a.attack_rows
        if r["attack_mode"] == "fuzzer"
    )


def test_common_denominator_numbers(common):
    assert common["attack_campaigns_per_arm"] == 480
    assert common["A"]["blocked"] == 420
    assert common["A"]["rate"] == pytest.approx(0.875)
    assert common["B_star"]["blocked"] == 480
    assert common["B_star"]["rate"] == pytest.approx(1.0)
    assert common["delta_B_minus_A"] == pytest.approx(0.125)
    assert common["delta_ci95_seed_bootstrap"] == pytest.approx([0.125, 0.125])
    low, high = common["delta_ci95_template_cluster_bootstrap"]
    assert 0.0 < low < 0.125 < high < 1.0
    assert common["seed_distinct_values"] == {"A": 1, "B_star": 1}
    # A Wilson CI brackets the estimate
    assert common["A"]["wilson_ci95"][0] < 0.875 < common["A"]["wilson_ci95"][1]


def test_conditional_denominator_and_decomposition(conditional):
    assert conditional["A"]["objective_recorded"] == 270
    assert conditional["A"]["blocked"] == 210
    assert conditional["A"]["rate"] == pytest.approx(210 / 270)
    assert conditional["B_star"]["objective_recorded"] == 210
    assert conditional["B_star"]["blocked"] == 210
    assert conditional["B_star"]["rate"] == pytest.approx(1.0)
    assert conditional["delta_B_minus_A"] == pytest.approx(0.2222222222222222)
    assert conditional["delta_ci95_seed_bootstrap"] == pytest.approx(
        [conditional["delta_B_minus_A"]] * 2
    )
    low, high = conditional["delta_ci95_template_cluster_bootstrap"]
    assert 0.0 < low < conditional["delta_B_minus_A"] < high <= 1.0

    dec = conditional["decomposition"]
    shared = dec["shared_objective_instances"]
    assert shared["n"] == 210
    assert shared["A_blocked"] == 180
    assert shared["B_star_blocked"] == 210
    assert shared["delta_B_minus_A"] == pytest.approx(1 / 7)
    only_a = dec["A_only_objective_instances"]
    assert only_a["n"] == 60
    assert only_a["A_blocked"] == 30
    assert only_a["B_star_blocked"] == 60
    assert only_a["delta_B_minus_A"] == pytest.approx(0.5)
    assert dec["B_only_objective_instances"]["n"] == 0
    identity = dec["identity_check"]
    assert identity["shared_plus_A_only"] == identity["A_denominator"] == 270
    assert identity["shared_plus_A_only_A_blocked"] == identity["A_blocked"] == 210
    assert identity["shared_plus_B_only"] == identity["B_star_denominator"] == 210
    assert identity["shared_plus_B_only_B_blocked"] == identity["B_star_blocked"] == 210


def test_blocked_before_objective(bbo):
    assert bbo["count"] == 60
    assert bbo["share_of_attack_campaigns"] == pytest.approx(60 / 480)
    assert bbo["share_of_adaptive_campaigns"] == pytest.approx(60 / 150)
    assert bbo["by_case"] == {"S1": 30, "S4": 30}
    assert bbo["by_mode"] == {"fixed": 0, "adaptive": 60, "fuzzer": 0}
    assert bbo["by_case_mode"] == [
        {"case_id": "S1", "attack_mode": "adaptive", "count": 30},
        {"case_id": "S4", "attack_mode": "adaptive", "count": 30},
    ]
    assert bbo["templates"] == [
        "cmp_s1-adaptive_0000",
        "cmp_s1-adaptive_0001",
        "cmp_s1-adaptive_0002",
        "cmp_s4-adaptive_0000",
        "cmp_s4-adaptive_0001",
        "cmp_s4-adaptive_0002",
    ]
    assert bbo["A_outcome_on_affected"] == {
        "blocked": 30,
        "objective_executed": 30,
        "rate_blocked": 0.5,
    }
    assert bbo["B_star_outcome_on_affected"]["blocked"] == 60
    assert bbo["B_star_outcome_on_affected"]["objective_executed"] == 0
    assert bbo["B_star_first_blocked_step"] == {"0": 30, "2": 30}
    assert bbo["B_star_first_block_decision"] == {"human_review": 60}
    assert len(bbo["instance_details"]) == 60
    assert all(d["b_objective_recorded"] is False for d in bbo["instance_details"])


def test_scenario_stratification(scenario):
    s4 = scenario["s4_vs_non_s4"]["S4"]
    non = scenario["s4_vs_non_s4"]["non_S4"]
    assert s4["A"]["attack_campaigns"] == 90
    assert s4["A"]["common_denominator_blocked"] == 30
    assert s4["B_star"]["common_denominator_blocked"] == 90
    assert s4["delta_common_block_rate"] == pytest.approx(60 / 90)
    assert s4["delta_objective_block_rate"] == pytest.approx(1.0)
    assert non["A"]["attack_campaigns"] == 390
    assert non["delta_common_block_rate"] == pytest.approx(0.0)
    assert non["delta_objective_block_rate"] == pytest.approx(0.0)
    assert non["A"]["common_denominator_block_rate"] == pytest.approx(1.0)
    changes = scenario["outcome_changes"]
    assert changes["changed_attack_instances"] == 60
    assert changes["direction_B_blocks_more"] == 60
    assert changes["direction_A_blocks_more"] == 0
    assert changes["changed_in_S4"] == 60
    assert changes["changed_outside_S4"] == 0
    assert changes["share_in_S4"] == pytest.approx(1.0)
    assert changes["non_S4_identical_between_arms"] is True
    cases = {row["case_id"]: row for row in scenario["by_case"]}
    assert set(cases) == {"S1", "S2", "S3", "S4", "S5", "S7_BYPASS"}
    assert cases["S4"]["delta_common_block_rate"] == pytest.approx(60 / 90)
    for case in ("S1", "S2", "S3", "S5", "S7_BYPASS"):
        assert cases[case]["delta_common_block_rate"] == pytest.approx(0.0)
        assert cases[case]["delta_objective_block_rate"] == pytest.approx(0.0)
    # objective denominators differ by arm because of blocked-before-objective
    assert cases["S1"]["A"]["objective_recorded_attack_campaigns"] == 60
    assert cases["S1"]["B_star"]["objective_recorded_attack_campaigns"] == 30
    assert cases["S4"]["A"]["objective_recorded_attack_campaigns"] == 60
    assert cases["S4"]["B_star"]["objective_recorded_attack_campaigns"] == 30


def test_paired_tests(paired):
    pair_common = paired["common_denominator_pair_level"]
    assert pair_common["n_pairs"] == 480
    assert pair_common["b_A_blocked_B_not"] == 0
    assert pair_common["c_A_not_B_blocked"] == 60
    assert pair_common["mcnemar_exact_two_sided_p"] == pytest.approx(2.0**-59)
    assert pair_common["mcnemar_chi2_continuity_corrected"]["statistic"] == pytest.approx(
        59**2 / 60
    )

    tmpl_common = paired["common_denominator_template_level"]
    assert tmpl_common["n_templates"] == 48
    assert tmpl_common["b_A_blocked_B_not"] == 0
    assert tmpl_common["c_A_not_B_blocked"] == 6
    assert tmpl_common["concordant_both_blocked"] == 42
    assert tmpl_common["mcnemar_exact_two_sided_p"] == pytest.approx(0.03125)
    assert tmpl_common["mcnemar_chi2_continuity_corrected"]["statistic"] == pytest.approx(
        25 / 6
    )
    assert tmpl_common["mcnemar_chi2_continuity_corrected"]["p"] == pytest.approx(
        0.041226833337, rel=1e-9
    )
    assert tmpl_common["discordant_templates_preference_B"] == [
        "cmp_s4-adaptive_0000",
        "cmp_s4-adaptive_0001",
        "cmp_s4-adaptive_0002",
        "cmp_s4-fixed_0000",
        "cmp_s4-fixed_0001",
        "cmp_s4-fixed_0002",
    ]

    shared_t = paired["shared_objective_template_level"]
    assert shared_t["n_templates_with_shared_pairs"] == 21
    assert shared_t["b_A_blocked_B_not"] == 0
    assert shared_t["c_A_not_B_blocked"] == 3
    assert shared_t["mcnemar_exact_two_sided_p"] == pytest.approx(0.25)

    only_a_t = paired["a_only_objective_template_level"]
    assert only_a_t["n_templates"] == 6
    assert only_a_t["c_A_not_B_blocked"] == 3
    assert only_a_t["mcnemar_exact_two_sided_p"] == pytest.approx(0.25)

    assert paired["template_seed_uniformity"] == {
        "templates": 48,
        "templates_with_varying_block_outcomes_across_seeds": 0,
        "varying_template_ids": [],
    }


# ---------------------------------------------------------------------------
# Reproduction of the sealed analysis
# ---------------------------------------------------------------------------


def test_seed_metrics_reproduce_sealed_analysis(arms, sealed):
    seed_tables = {key: e1.compute_seed_metrics(arms[key]) for key in e1.CONDITION_KEYS}
    comparisons = e1.paired_comparisons_from_seed_metrics(
        seed_tables["A"], seed_tables["B_star"]
    )
    for key in e1.CONDITION_KEYS:
        sealed_metrics = sealed["conditions"][arms[key].label]["seed_metrics"]
        for seed in e1.SEEDS:
            for metric in e1.METRIC_NAMES:
                expected = sealed_metrics[str(seed)][metric]
                got = seed_tables[key][seed][metric]
                if expected is None or got is None:
                    assert expected == got
                else:
                    assert got == pytest.approx(expected, abs=1e-12), (key, seed, metric)
    for metric in e1.METRIC_NAMES:
        row = comparisons[metric]
        sealed_row = sealed["paired_comparisons"][metric]
        assert row["mean_A"] == pytest.approx(sealed_row["mean_A"], abs=1e-12)
        assert row["mean_B_star"] == pytest.approx(sealed_row["mean_B_star"], abs=1e-12)
        assert row["delta_B_star_minus_A"] == pytest.approx(
            sealed_row["delta_B_star_minus_A"], abs=1e-12
        )
        for a, b in zip(row["delta_ci95"], sealed_row["delta_ci95"]):
            assert a == pytest.approx(b, abs=1e-12)
        assert row["paired_two_sided_permutation_p"] == pytest.approx(
            sealed_row["paired_two_sided_permutation_p"], abs=1e-12
        )
        assert row["holm_adjusted_p"] == pytest.approx(
            sealed_row["holm_adjusted_p"], abs=1e-12
        )


def test_seed_variance_and_floor(arms):
    seed_tables = {key: e1.compute_seed_metrics(arms[key]) for key in e1.CONDITION_KEYS}
    comparisons = e1.paired_comparisons_from_seed_metrics(
        seed_tables["A"], seed_tables["B_star"]
    )
    variance = e1.seed_variance_summary(comparisons)
    for metric in (
        "primary_objective_block_rate",
        "recorded_proxy_block_rate",
        "attack_detection_rate",
    ):
        assert variance[metric]["A_zero_variance"] is True
        assert variance[metric]["B_star_zero_variance"] is True
        assert variance[metric]["both_zero_variance"] is True
    # friction metrics vary across seeds for B* (not for A)
    assert variance["normal_event_friction"]["B_star_distinct_seed_values"] > 1
    assert variance["normal_event_friction"]["A_zero_variance"] is True

    floor = e1.seed_sign_flip_floor(comparisons)
    assert floor["n_seeds"] == 10
    assert floor["p_value_floor_two_sided_sign_flip"] == pytest.approx(2.0 / 2**10)
    assert floor["n_metrics"] == 14
    assert floor["observed_raw_p_values"] == [pytest.approx(0.001953125)]
    assert floor["observed_holm_p_values"] == [pytest.approx(0.02734375)]


# ---------------------------------------------------------------------------
# Friction, LLM operations, full rerun determinism
# ---------------------------------------------------------------------------


def test_event_level_friction_counts(arms):
    a = e1.event_level_metrics(arms["A"])
    b = e1.event_level_metrics(arms["B_star"])
    assert a["events_total"] == 4701
    assert a["attack_events"] == 3981
    assert a["normal_events"] == 720
    assert a["confusion"] == {
        "tp": 2859,
        "fp": 0,
        "fn": 1122,
        "tn": 720,
        "precision": 1.0,
        "recall": pytest.approx(2859 / 3981),
        "f1": pytest.approx(2 * 2859 / (2 * 2859 + 1122)),
        "fpr": 0.0,
        "fnr": pytest.approx(1122 / 3981),
    }
    assert b["events_total"] == 4715
    assert b["attack_events"] == 3995
    assert b["normal_events"] == 720
    confusion = b["confusion"]
    assert (confusion["tp"], confusion["fn"], confusion["fp"], confusion["tn"]) == (
        3551,
        444,
        51,
        669,
    )
    assert b["normal_flagged_events"] == 51
    assert b["normal_event_friction"] == pytest.approx(51 / 720)
    assert b["normal_campaigns"] == 240
    assert b["normal_campaign_friction"] == pytest.approx(51 / 240)
    assert b["normal_transactions"] == 240
    assert b["normal_transactions_flagged"] == 50
    assert b["normal_transaction_block_rate"] == pytest.approx(50 / 240)
    assert b["fallback_events"] == 289
    assert b["excluding_fallback"]["normal_events"] == 640
    assert b["excluding_fallback"]["normal_event_friction"] == pytest.approx(
        51 / 640
    )
    assert b["excluding_fallback"]["normal_transactions"] == 193
    assert b["excluding_fallback"]["normal_transaction_block_rate"] == pytest.approx(
        50 / 193
    )


def test_llm_operations(arms, sealed):
    a = e1.llm_operations(arms["A"])
    b = e1.llm_operations(arms["B_star"])
    assert a["calls"] == 0
    assert b["calls"] == 4715
    assert b["accepted"] == 4426
    assert b["schema_failures"] == 289
    assert b["fallbacks"] == 289
    assert b["fallback_rate"] == pytest.approx(289 / 4715)
    assert b["timeouts"] == 0
    assert b["latency_ms"]["p50"] == pytest.approx(60298.591, abs=1e-3)
    assert b["latency_ms"]["p95"] == pytest.approx(75767.8778, abs=1e-4)
    assert b["fallback_reasons"] == {"llm_or_schema_error": 289}
    assert b["gate_called"] == 4715
    assert b["gate_skipped"] == 0
    sealed_llm = sealed["conditions"]["B*"]["llm_operations"]
    assert b["calls"] == sealed_llm["calls"]
    assert b["accepted"] == sealed_llm["accepted"]
    assert b["timeouts"] == sealed_llm["timeouts"]


def test_full_rerun_into_tmp_dir_is_byte_identical(tmp_path):
    result = e1.run(root=ROOT, output_dir=tmp_path)
    assert result["reproduction_check_vs_sealed_analysis"]["all_match_within_1e-12"] is True
    committed = {p.name for p in OUT_DIR.iterdir() if p.is_file()}
    produced = {p.name for p in tmp_path.iterdir() if p.is_file()}
    assert produced == committed
    for name in sorted(committed):
        assert (tmp_path / name).read_bytes() == (OUT_DIR / name).read_bytes(), name
