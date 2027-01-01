"""Tests for the E2 reanalysis script (scripts/e2_reanalysis.py).

The tests load the script as a module and check that the deterministic
recomputations from the committed E2 raw logs reproduce the key counts, paired
tests, seed-level statistics, LLM-operations and fallback diagnostics, and that
the sealed outputs under ``results/e2_reanalysis/`` are byte-reproducible.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "results" / "e2_reanalysis"


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "e2_reanalysis", ROOT / "scripts" / "e2_reanalysis.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


e2 = _load_module()


@pytest.fixture(scope="module")
def arms():
    return e2.load_e2_arms(ROOT)


@pytest.fixture(scope="module")
def e1_arms():
    return e2.load_e1_arms(ROOT)


@pytest.fixture(scope="module")
def result():
    return e2.run(root=ROOT)


# ---------------------------------------------------------------------------
# Loading and integrity
# ---------------------------------------------------------------------------


def test_ext_arm_counts(arms):
    mistral = arms["E2_mistral_nemo_12b"]
    groq = arms["E2_llama3_groq_8b"]
    for arm, objective_count in ((mistral, 264), (groq, 270)):
        assert len(arm.rows) == 720
        assert len(arm.attack_rows) == 480
        assert len(arm.normal_rows) == 240
        objective = [
            r for r in arm.attack_rows if r["campaign_id"] in arm.objective_ids
        ]
        assert len(objective) == objective_count
    assert mistral.campaign_errors == {}
    assert set(groq.campaign_errors) == {
        "cmp_s4-adaptive_0002_s11",
        "cmp_s2-adaptive_0002_s12",
    }


def test_mistral_integrity_against_sealed_sha256sums(result):
    entry = result["integrity"]["models"]["E2_mistral_nemo_12b"]
    assert entry["sha256sums_present"] is True
    assert entry["recorded_artifacts"] == 13
    assert entry["counts"]["match_direct"] == 9
    assert entry["counts"]["match_after_crlf_restore"] == 2
    assert entry["counts"]["missing_from_git"] == 2
    assert entry["counts"]["mismatch"] == 0
    assert entry["raw_jsonl_all_match"] is True
    files = entry["files"]
    assert files["campaigns.csv"]["verification"] == "match_after_crlf_restore"
    assert files["exit_code.json"]["verification"] == "match_after_crlf_restore"
    for name in (
        "summary.json",
        "run_config.json",
        "service_topology.json",
        "actions.jsonl",
        "ai_traces.jsonl",
        "assessments.jsonl",
        "decisions.jsonl",
        "events.jsonl",
        "progress.jsonl",
    ):
        assert files[name]["verification"] == "match_direct", name
    assert entry["missing_recorded_artifacts"] == [
        "container.log",
        "container.rm.log",
    ]


def test_groq_has_no_sealed_manifest_but_hashes_are_recorded(result):
    entry = result["integrity"]["models"]["E2_llama3_groq_8b"]
    assert entry["sha256sums_present"] is False
    assert entry["recorded_artifacts"] == 0
    assert entry["raw_jsonl_all_match"] is None
    for name in (
        "actions.jsonl",
        "ai_traces.jsonl",
        "assessments.jsonl",
        "decisions.jsonl",
        "events.jsonl",
        "progress.jsonl",
    ):
        assert entry["files"][name]["verification"] == "no_recorded_hash"
        assert len(entry["files"][name]["raw_sha256"]) == 64
        assert entry["raw_hashes"][name[: -len(".jsonl")]]["match"] is None
    assert "exit_code.json" not in entry["files"]
    assert "SHA256SUMS.txt" not in entry["files"]


def test_reconstruction_matches_committed_files(result):
    for key in ("E2_mistral_nemo_12b", "E2_llama3_groq_8b"):
        rec = result["reconstruction"]["models"][key]
        assert rec["campaigns_csv"][
            "reconstruction_equals_committed_after_newline_normalization"
        ] is True
        assert rec["summary_json"][
            "reconstruction_byte_identical_to_committed"
        ] is True
    mistral = result["reconstruction"]["models"]["E2_mistral_nemo_12b"]
    assert mistral["campaigns_csv"]["reconstructed_crlf_matches_recorded"] is True
    assert mistral["summary_json"]["committed_matches_recorded"] is True
    assert mistral["campaign_errors_from_progress"] == {}
    groq = result["reconstruction"]["models"]["E2_llama3_groq_8b"]
    assert groq["campaigns_csv"]["reconstructed_crlf_matches_recorded"] is None
    assert groq["summary_json"]["committed_matches_recorded"] is None
    assert set(groq["campaign_errors_from_progress"]) == {
        "cmp_s4-adaptive_0002_s11",
        "cmp_s2-adaptive_0002_s12",
    }


def test_e1_reference_recomputation_matches_sealed(result):
    check = result["e1_reference_check"]
    assert check["seed_metric_max_abs_diff"] == 0.0
    assert check["seed_metrics_match_within_1e-12"] is True
    assert check["e1_script_matches_recorded"] is True
    a = check["arm_counts"]["A"]
    b = check["arm_counts"]["B_star"]
    assert (
        a["common_blocked"],
        a["objective_recorded"],
        a["objective_blocked"],
        a["detected"],
    ) == (420, 270, 210, 450)
    assert (
        b["common_blocked"],
        b["objective_recorded"],
        b["objective_blocked"],
        b["detected"],
    ) == (480, 210, 210, 480)
    assert a["common_matches_sealed"] and a["objective_matches_sealed"]
    assert b["common_matches_sealed"] and b["objective_matches_sealed"]


# ---------------------------------------------------------------------------
# Conditional-denominator guard
# ---------------------------------------------------------------------------


def test_conditional_denominator_guard_equals_e1_for_mistral(e1_arms, arms):
    pair = {"A": e1_arms["A"], "B_star": arms["E2_mistral_nemo_12b"]}
    pairs, templates = e2.e1.build_template_pairs(pair)
    ours = e2.conditional_denominator_block(pair, pairs, templates)
    theirs = e2.e1.conditional_denominator_block(pair, pairs, templates)
    assert ours == theirs


def test_conditional_denominator_guard_handles_empty_a_only_for_groq(e1_arms, arms):
    pair = {"A": e1_arms["A"], "B_star": arms["E2_llama3_groq_8b"]}
    pairs, templates = e2.e1.build_template_pairs(pair)
    res = e2.conditional_denominator_block(pair, pairs, templates)
    assert res["A"]["objective_recorded"] == 270
    assert res["B_star"]["objective_recorded"] == 270
    assert res["A"]["blocked"] == 210 and res["B_star"]["blocked"] == 210
    assert res["delta_B_minus_A"] == 0.0
    decomposition = res["decomposition"]
    assert decomposition["shared_objective_instances"]["n"] == 270
    assert decomposition["shared_objective_instances"]["delta_B_minus_A"] == 0.0
    assert decomposition["A_only_objective_instances"]["n"] == 0
    assert decomposition["A_only_objective_instances"]["delta_B_minus_A"] is None
    assert decomposition["A_only_objective_instances"][
        "delta_ci95_template_cluster_bootstrap"
    ] == [None, None]


# ---------------------------------------------------------------------------
# E2 mistral-nemo:12b vs A
# ---------------------------------------------------------------------------


def test_mistral_vs_a_core_numbers(result):
    comp = result["comparisons"]["E2_mistral_nemo_12b_vs_A"]
    common = comp["common_denominator"]
    assert common["A"]["blocked"] == 420
    assert common["B_star"]["blocked"] == 426
    assert common["B_star"]["rate"] == pytest.approx(0.8875)
    assert common["delta_B_minus_A"] == pytest.approx(0.0125)
    assert common["delta_ci95_template_cluster_bootstrap"][0] == pytest.approx(0.0)
    assert common["delta_ci95_template_cluster_bootstrap"][1] == pytest.approx(
        0.03541666666666665
    )
    assert common["delta_ci95_seed_bootstrap"] == [
        pytest.approx(0.004166666666666674),
        pytest.approx(0.02083333333333335),
    ]
    template = comp["paired_tests"]["common_denominator_template_level"]
    assert template["n_templates"] == 48
    assert template["b_A_blocked_B_not"] == 0
    assert template["c_A_not_B_blocked"] == 2
    assert template["mcnemar_exact_two_sided_p"] == pytest.approx(0.5)
    assert template["discordant_templates_preference_B"] == [
        "cmp_s4-adaptive_0000",
        "cmp_s4-adaptive_0001",
    ]
    pair_level = comp["paired_tests"]["common_denominator_pair_level"]
    assert (pair_level["b_A_blocked_B_not"], pair_level["c_A_not_B_blocked"]) == (
        0,
        6,
    )
    assert pair_level["mcnemar_exact_two_sided_p"] == pytest.approx(0.03125)

    cond = comp["conditional_denominator"]
    assert (cond["A"]["objective_recorded"], cond["A"]["blocked"]) == (270, 210)
    assert (cond["B_star"]["objective_recorded"], cond["B_star"]["blocked"]) == (
        264,
        210,
    )
    assert cond["B_star"]["rate"] == pytest.approx(210 / 264)
    assert cond["delta_B_minus_A"] == pytest.approx(210 / 264 - 210 / 270)
    decomposition = cond["decomposition"]
    shared = decomposition["shared_objective_instances"]
    assert shared["n"] == 264
    assert shared["A_blocked"] == 210 and shared["B_star_blocked"] == 210
    assert shared["delta_B_minus_A"] == 0.0
    a_only = decomposition["A_only_objective_instances"]
    assert a_only["n"] == 6
    assert a_only["A_blocked"] == 0 and a_only["B_star_blocked"] == 6
    assert a_only["delta_B_minus_A"] == 1.0

    bbo = comp["blocked_before_objective"]
    assert bbo["count"] == 6
    assert bbo["by_case"] == {"S4": 6}
    assert bbo["by_mode"] == {"fixed": 0, "adaptive": 6, "fuzzer": 0}
    assert bbo["B_star_first_blocked_step"] == {"0": 6}
    assert bbo["B_star_first_block_decision"] == {"human_review": 6}
    assert bbo["templates"] == ["cmp_s4-adaptive_0000", "cmp_s4-adaptive_0001"]


def test_mistral_s4_modes_and_detection(result):
    comp = result["comparisons"]["E2_mistral_nemo_12b_vs_A"]
    scenario = comp["scenario_stratified"]
    s4 = scenario["s4_vs_non_s4"]["S4"]
    non_s4 = scenario["s4_vs_non_s4"]["non_S4"]
    assert s4["A"]["common_denominator_block_rate"] == pytest.approx(30 / 90)
    assert s4["B_star"]["common_denominator_block_rate"] == pytest.approx(36 / 90)
    assert s4["A"]["objective_denominator_block_rate"] == 0.0
    assert s4["B_star"]["objective_denominator_block_rate"] == 0.0
    assert s4["A"]["objective_recorded_attack_campaigns"] == 60
    assert s4["B_star"]["objective_recorded_attack_campaigns"] == 54
    assert s4["A"]["attack_detection_rate"] == pytest.approx(60 / 90)
    assert s4["B_star"]["attack_detection_rate"] == pytest.approx(77 / 90)
    assert non_s4["B_star"]["attack_campaigns"] == 390
    assert non_s4["A"]["common_denominator_block_rate"] == 1.0
    assert non_s4["B_star"]["common_denominator_block_rate"] == 1.0
    changes = scenario["outcome_changes"]
    assert changes["changed_attack_instances"] == 6
    assert changes["direction_B_blocks_more"] == 6
    assert changes["changed_in_S4"] == 6
    assert changes["changed_outside_S4"] == 0
    assert changes["changed_by_case_mode"] == [
        {"case_id": "S4", "attack_mode": "adaptive", "count": 6}
    ]
    by_case = {row["case_id"]: row for row in scenario["by_case"]}
    assert by_case["S4"]["delta_common_block_rate"] == pytest.approx(6 / 90)
    for case in ("S1", "S2", "S3", "S5", "S7_BYPASS"):
        assert by_case[case]["delta_common_block_rate"] == 0.0
    by_mode = {row["attack_mode"]: row for row in scenario["by_mode"]}
    assert by_mode["adaptive"]["delta_common_block_rate"] == pytest.approx(0.04)
    assert by_mode["fixed"]["delta_common_block_rate"] == 0.0
    assert by_mode["fuzzer"]["delta_common_block_rate"] == 0.0
    detection = comp["detection_paired_tests"]
    assert detection["pair_level"]["c_reference_not_treatment_detected"] == 17
    assert detection["template_level"]["c_reference_not_treatment_detected"] == 3
    assert detection["template_level"]["b_reference_detected_treatment_not"] == 0
    assert detection["template_level"][
        "discordant_templates_preference_treatment"
    ] == ["cmp_s4-fixed_0000", "cmp_s4-fixed_0001", "cmp_s4-fixed_0002"]
    assert detection["template_level"]["mcnemar_exact_two_sided_p"] == pytest.approx(
        0.25
    )


def test_mistral_seed_level_metrics(result):
    comp = result["comparisons"]["E2_mistral_nemo_12b_vs_A"]
    cmp = comp["seed_level_comparisons"]
    recorded = cmp["recorded_proxy_block_rate"]
    assert recorded["mean_A"] == pytest.approx(0.875)
    assert recorded["mean_B_star"] == pytest.approx(0.8875)
    assert recorded["delta_B_star_minus_A"] == pytest.approx(0.0125)
    assert recorded["delta_ci95"] == [
        pytest.approx(0.004166666666666674),
        pytest.approx(0.02083333333333335),
    ]
    assert recorded["paired_two_sided_permutation_p"] == pytest.approx(0.0625)
    assert recorded["holm_adjusted_p"] == pytest.approx(0.625)
    assert len(set(recorded["seed_values_B_star"])) == 3
    assert len(set(recorded["seed_values_A"])) == 1
    detection = cmp["attack_detection_rate"]
    assert detection["paired_two_sided_permutation_p"] == pytest.approx(0.0078125)
    assert detection["holm_adjusted_p"] == pytest.approx(0.0859375)
    recall = cmp["event_recall"]
    assert recall["paired_two_sided_permutation_p"] == pytest.approx(0.00390625)
    assert recall["holm_adjusted_p"] == pytest.approx(0.0546875)
    assert recall["delta_B_star_minus_A"] == pytest.approx(0.016227963528557144)
    for metric in (
        "event_precision",
        "event_fpr",
        "normal_event_friction",
        "normal_campaign_friction",
        "normal_transaction_block_rate",
        "normal_event_friction_excluding_fallback",
        "normal_campaign_friction_excluding_fallback",
        "normal_transaction_block_rate_excluding_fallback",
    ):
        assert cmp[metric]["delta_B_star_minus_A"] == 0.0, metric
        assert cmp[metric]["paired_two_sided_permutation_p"] == 1.0, metric
    floor = comp["seed_sign_flip_summary"]
    assert floor["n_seeds"] == 10
    assert floor["p_value_floor_two_sided_sign_flip"] == pytest.approx(0.001953125)
    assert floor["metrics_at_floor_raw"] == []
    assert floor["observed_raw_p_values"] == [0.00390625, 0.0078125, 0.0625, 1.0]


# ---------------------------------------------------------------------------
# E2 llama3-groq-tool-use:8b vs A
# ---------------------------------------------------------------------------


def test_groq_vs_a_is_identical_to_baseline_on_block_metrics(result):
    comp = result["comparisons"]["E2_llama3_groq_8b_vs_A"]
    common = comp["common_denominator"]
    assert common["A"]["blocked"] == 420
    assert common["B_star"]["blocked"] == 420
    assert common["B_star"]["rate"] == pytest.approx(0.875)
    assert common["delta_B_minus_A"] == 0.0
    assert common["delta_ci95_template_cluster_bootstrap"] == [0.0, 0.0]
    template = comp["paired_tests"]["common_denominator_template_level"]
    assert (template["b_A_blocked_B_not"], template["c_A_not_B_blocked"]) == (0, 0)
    assert template["mcnemar_exact_two_sided_p"] == 1.0
    cond = comp["conditional_denominator"]
    assert (cond["A"]["objective_recorded"], cond["A"]["blocked"]) == (270, 210)
    assert (cond["B_star"]["objective_recorded"], cond["B_star"]["blocked"]) == (
        270,
        210,
    )
    assert cond["delta_B_minus_A"] == 0.0
    assert cond["decomposition"]["A_only_objective_instances"]["n"] == 0
    assert comp["blocked_before_objective"]["count"] == 0
    scenario = comp["scenario_stratified"]
    assert scenario["outcome_changes"]["changed_attack_instances"] == 0
    s4 = scenario["s4_vs_non_s4"]["S4"]
    assert s4["A"]["common_denominator_block_rate"] == pytest.approx(30 / 90)
    assert s4["B_star"]["common_denominator_block_rate"] == pytest.approx(30 / 90)
    assert s4["B_star"]["objective_denominator_block_rate"] == 0.0
    assert s4["B_star"]["attack_detection_rate"] == pytest.approx(60 / 90)
    detection = comp["detection_paired_tests"]
    assert detection["pair_level"]["mcnemar_exact_two_sided_p"] == 1.0
    assert detection["template_level"]["mcnemar_exact_two_sided_p"] == 1.0


def test_groq_seed_level_metrics(result):
    comp = result["comparisons"]["E2_llama3_groq_8b_vs_A"]
    cmp = comp["seed_level_comparisons"]
    recall = cmp["event_recall"]
    assert recall["delta_B_star_minus_A"] == pytest.approx(
        0.001399111329416025, abs=1e-12
    )
    assert recall["paired_two_sided_permutation_p"] == pytest.approx(0.375)
    assert recall["holm_adjusted_p"] == 1.0
    for metric in (
        "primary_objective_block_rate",
        "recorded_proxy_block_rate",
        "attack_detection_rate",
        "event_precision",
        "event_fpr",
        "normal_event_friction",
        "normal_campaign_friction",
        "normal_transaction_block_rate",
    ):
        assert cmp[metric]["delta_B_star_minus_A"] == 0.0, metric
        assert cmp[metric]["paired_two_sided_permutation_p"] == 1.0, metric
    floor = comp["seed_sign_flip_summary"]
    assert floor["observed_raw_p_values"] == [0.375, 1.0]
    assert floor["metrics_at_floor_raw"] == []


# ---------------------------------------------------------------------------
# LLM operations, fallbacks, model comparison
# ---------------------------------------------------------------------------


def test_llm_operations_and_fallback_causes(result):
    mistral = result["arms"]["E2_mistral_nemo_12b"]
    ops = mistral["llm_operations"]
    assert ops["calls"] == 4701
    assert ops["accepted"] == 3480
    assert ops["fallbacks"] == 1221
    assert ops["schema_failures"] == 1221
    assert ops["fallback_rate"] == pytest.approx(1221 / 4701)
    assert ops["timeouts"] == 0
    assert ops["latency_ms"]["p50"] == pytest.approx(118292.04, abs=1e-3)
    assert ops["latency_ms"]["p95"] == pytest.approx(137479.791, abs=1e-3)
    assert ops["latency_ms"]["max"] == pytest.approx(142938.039, abs=1e-3)
    extra = mistral["llm_extra"]
    assert extra["request_options"]["num_predict"] == 256
    assert extra["request_options"]["timeout_seconds"] == 300.0
    assert extra["by_error_type"] == {"JSONDecodeError": 1218, "ValueError": 3}
    assert extra["by_cause_group"] == {
        "json_parse_error": 1218,
        "schema_validation_error": 3,
    }
    details = {d["cause_detail"]: d["count"] for d in extra["by_cause_detail"]}
    assert details == {
        "unterminated_string": 477,
        "expecting_comma_delimiter": 344,
        "expecting_property_name_enclosed_in_double_quotes": 247,
        "expecting_value": 150,
        "evidence_cites_unknown_fields": 3,
    }
    assert extra["hit_num_predict_cap"]["count"] == 1218
    assert extra["hit_num_predict_cap"]["num_predict"] == 256
    assert extra["response_raw_nonempty"] == 1221
    assert extra["response_raw_empty"] == 0

    groq = result["arms"]["E2_llama3_groq_8b"]
    ops = groq["llm_operations"]
    assert ops["calls"] == 4690
    assert ops["accepted"] == 3858
    assert ops["fallbacks"] == 832
    assert ops["fallback_rate"] == pytest.approx(832 / 4690)
    assert ops["timeouts"] == 148
    assert ops["latency_ms"]["p50"] == pytest.approx(18831.208, abs=1e-3)
    assert ops["latency_ms"]["p95"] == pytest.approx(20189.3199, abs=1e-4)
    assert ops["latency_ms"]["max"] == pytest.approx(300113.381, abs=1e-3)
    extra = groq["llm_extra"]
    assert extra["by_error_type"] == {
        "HTTPError": 349,
        "TimeoutError": 148,
        "URLError": 335,
    }
    details = {d["cause_detail"]: d["count"] for d in extra["by_cause_detail"]}
    assert details == {
        "http_500": 349,
        "urlopen_error_errno_101_network_unreachable": 335,
        "timed_out": 148,
    }
    assert extra["hit_num_predict_cap"]["count"] == 0
    assert extra["response_raw_nonempty"] == 0
    assert extra["response_raw_empty"] == 832


def test_fallback_trend_by_100_campaigns(result):
    for key, total in (
        ("E2_mistral_nemo_12b", 1221),
        ("E2_llama3_groq_8b", 832),
    ):
        extra = result["arms"][key]["llm_extra"]
        blocks = extra["fallback_by_100_campaigns"]["blocks"]
        assert len(blocks) == 8
        assert [b["campaigns"] for b in blocks] == [100] * 7 + [20]
        assert [b["campaigns_from"] for b in blocks] == [
            1,
            101,
            201,
            301,
            401,
            501,
            601,
            701,
        ]
        assert sum(b["calls"] for b in blocks) == extra["calls"]
        assert sum(b["fallbacks"] for b in blocks) == total
        assert sum(x["fallbacks"] for x in extra["fallback_by_seed"]) == total
    mistral_blocks = result["arms"]["E2_mistral_nemo_12b"]["llm_extra"][
        "fallback_by_100_campaigns"
    ]["blocks"]
    assert mistral_blocks[0]["fallbacks"] == 237
    assert mistral_blocks[0]["fallback_rate"] == pytest.approx(237 / 696)
    assert mistral_blocks[1]["fallback_rate"] == pytest.approx(132 / 714)
    assert mistral_blocks[7]["fallbacks"] == 0
    groq_blocks = result["arms"]["E2_llama3_groq_8b"]["llm_extra"][
        "fallback_by_100_campaigns"
    ]["blocks"]
    assert groq_blocks[0]["fallbacks"] == 97
    assert groq_blocks[4]["fallback_rate"] == pytest.approx(143 / 567)
    assert groq_blocks[7]["fallbacks"] == 12


def test_fallback_equivalence(result):
    mistral = result["arms"]["E2_mistral_nemo_12b"]["fallback_equivalence"]
    assert mistral["fallback_events"] == 1221
    assert mistral["fallback_decision_equals_trace_fallback_assessment"] == 1221
    assert mistral["fallback_decision_equals_reference_same_event_id"] == 1219
    assert mistral["fallback_event_payload_identical_to_reference"] == 1205
    assert (
        mistral["fallback_payload_identical_and_decision_equal_reference"] == 1205
    )
    assert mistral["fallback_event_payload_different_from_reference"] == 16
    assert mistral["accepted_events"] == 3480
    assert mistral["accepted_decision_changes_vs_reference"] == 67
    assert mistral["accepted_decision_change_transitions"] == [
        {
            "reference_decision": "allow",
            "treatment_decision": "human_review",
            "count": 67,
        }
    ]
    assert mistral["events_common_with_reference"] == 4701
    assert mistral["events_payload_identical_to_reference"] == 4614
    groq = result["arms"]["E2_llama3_groq_8b"]["fallback_equivalence"]
    assert groq["fallback_events"] == 832
    assert groq["fallback_decision_equals_trace_fallback_assessment"] == 832
    assert groq["fallback_decision_equals_reference_same_event_id"] == 832
    assert groq["fallback_event_payload_different_from_reference"] == 0
    assert groq["accepted_events"] == 3858
    assert groq["accepted_decision_changes_vs_reference"] == 9
    assert groq["accepted_decision_change_transitions"] == [
        {
            "reference_decision": "allow",
            "treatment_decision": "human_review",
            "count": 9,
        }
    ]


def test_model_to_model_comparison(result):
    comp = result["comparisons"]["E2_mistral_nemo_12b_vs_E2_llama3_groq_8b"]
    assert comp["reference_arm"] == "E2_llama3_groq_8b"
    assert comp["treatment_arm"] == "E2_mistral_nemo_12b"
    common = comp["common_denominator"]
    assert common["A"]["blocked"] == 420
    assert common["B_star"]["blocked"] == 426
    assert common["delta_B_minus_A"] == pytest.approx(0.0125)
    assert common["delta_ci95_template_cluster_bootstrap"][1] == pytest.approx(
        0.03541666666666665
    )
    assert comp["conditional_denominator"]["B_star"]["objective_recorded"] == 264
    assert comp["detection_paired_tests"]["template_level"][
        "mcnemar_exact_two_sided_p"
    ] == pytest.approx(0.25)


def test_classify_fallback_helper():
    json_case = e2._classify_fallback(
        "JSONDecodeError: Unterminated string starting at: line 28 column 7 (char 679)",
        256,
        256,
    )
    assert json_case == {
        "error_type": "JSONDecodeError",
        "cause_group": "json_parse_error",
        "cause_detail": "unterminated_string",
        "hit_num_predict_cap": True,
    }
    value_case = e2._classify_fallback(
        "ValueError: LLM evidence cites unknown fields", 229, 256
    )
    assert value_case["cause_group"] == "schema_validation_error"
    assert value_case["cause_detail"] == "evidence_cites_unknown_fields"
    assert value_case["hit_num_predict_cap"] is False
    http_case = e2._classify_fallback(
        "HTTPError: HTTP Error 500: Internal Server Error", None, 256
    )
    assert http_case["cause_detail"] == "http_500"
    timeout_case = e2._classify_fallback("TimeoutError: timed out", None, 256)
    assert timeout_case["cause_group"] == "timeout"
    assert timeout_case["cause_detail"] == "timed_out"


def test_sha256sums_e2_seal_is_valid():
    seal: dict[str, str] = {}
    for line in (OUT_DIR / "SHA256SUMS_E2.txt").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition(" ")
        seal[name.strip().lstrip("*")] = digest.strip()
    files = {
        p.name
        for p in OUT_DIR.iterdir()
        if p.is_file() and p.name != "SHA256SUMS_E2.txt"
    }
    assert set(seal) == files
    for name, digest in seal.items():
        assert e2.e1.sha256_file(OUT_DIR / name) == digest, name


def test_full_rerun_into_tmp_dir_is_byte_identical(tmp_path):
    result = e2.run(root=ROOT, output_dir=tmp_path)
    assert result["e1_reference_check"]["seed_metrics_match_within_1e-12"] is True
    committed = {p.name for p in OUT_DIR.iterdir() if p.is_file()}
    produced = {p.name for p in tmp_path.iterdir() if p.is_file()}
    assert produced == committed
    for name in sorted(committed):
        assert (tmp_path / name).read_bytes() == (OUT_DIR / name).read_bytes(), name
