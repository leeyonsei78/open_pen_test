from __future__ import annotations

import copy
import hashlib
from datetime import datetime, timedelta, timezone

import pytest

from finsec.mock_lab import assurance, judge
from finsec.mock_lab.assurance import (
    AI_DEPLOYMENT_MODES,
    DRILL_RESPONSE_OUTPUTS,
    DRILL_SCENARIO_TYPES,
    DRILL_SLA_METRICS,
    EPISODE_STATE_SURFACES,
    NONDESTRUCTIVE_CHECKS,
    PRODUCT_TIERS,
    PRODUCT_TIER_ORDER,
    PROHIBITED_CHECKS,
    RED_TO_DRILL_TRIGGER_TIERS,
    RESEARCH_LAB_HARDENING_PROFILE,
    AIDeploymentModePolicy,
    AIDeploymentModePolicyError,
    AssessmentScopeGate,
    EpisodeResetError,
    HardeningProfileError,
    ProductTierPolicy,
    ProductTierPolicyError,
    RedToDrillMapping,
    ai_deployment_mode_catalog,
    assert_valid_episode_reset_checklist,
    assert_valid_hardening_profile,
    audit_run_integrity,
    clopper_pearson_interval,
    clopper_pearson_upper_bound,
    compute_friction_budget,
    episode_reset_template,
    friction_budget_within_limits,
    goal_outcome_tier,
    map_vector_to_scenarios,
    mcnemar_test,
    product_tier_catalog,
    saturation_report,
    validate_episode_reset_checklist,
    validate_hardening_profile,
    verify_sources,
)

NOW = datetime(2026, 12, 21, 9, 0, tzinfo=timezone.utc)
FUTURE = (NOW + timedelta(days=1)).isoformat()


# --- normal-customer friction budget F -------------------------------------


def test_friction_budget_reports_completion_challenges_delay_and_abandonment() -> None:
    tasks = [
        {"normal_task_complete": True, "challenge_count": 1, "extra_delay": 30},
        {
            "normal_task_complete": False,
            "challenge_count": 2,
            "extra_delay": 120,
            "abandoned": True,
        },
        {"normal_task_complete": True, "challenge_count": 0, "extra_delay": 0},
        {"completed": False, "challenges": 1, "extra_delay_seconds": 60, "abandoned": False},
    ]
    report = compute_friction_budget(tasks)
    assert report["tasks"] == 4
    assert report["normal_task_complete"] == 2
    assert report["normal_task_complete_rate"] == pytest.approx(0.5)
    assert report["challenge_count"] == 4
    assert report["challenge_count_mean"] == pytest.approx(1.0)
    assert report["extra_delay"] == pytest.approx(210.0)
    assert report["extra_delay_mean"] == pytest.approx(52.5)
    assert report["abandoned"] == 1
    assert report["abandonment_rate"] == pytest.approx(0.25)
    # costs: 1+0.5=1.5, 2+2+5=9, 0, 1+1+2=4 -> 14.5/4 = 3.625
    assert report["friction_budget"] == pytest.approx(3.625)
    assert report["method"] == "per_task_weighted_friction_v1"


def test_friction_budget_defaults_missing_abandoned_to_not_completed() -> None:
    report = compute_friction_budget(
        [{"completed": False, "challenge_count": 0, "extra_delay": 0}]
    )
    assert report["abandoned"] == 1
    assert report["abandonment_rate"] == pytest.approx(1.0)
    assert report["friction_budget"] == pytest.approx(5.0)


def test_friction_budget_accepts_custom_weights_and_empty_input() -> None:
    report = compute_friction_budget(
        [{"normal_task_complete": True, "challenge_count": 2, "extra_delay": 0}],
        weights={"challenge_count": 0.5},
    )
    assert report["friction_budget"] == pytest.approx(1.0)
    empty = compute_friction_budget([])
    assert empty["tasks"] == 0
    assert empty["friction_budget"] is None
    assert empty["normal_task_complete_rate"] is None


def test_friction_budget_rejects_negative_values() -> None:
    with pytest.raises(ValueError):
        compute_friction_budget([{"challenge_count": -1}])
    with pytest.raises(ValueError):
        compute_friction_budget([{"extra_delay": -0.1}])


def test_friction_budget_within_limits() -> None:
    report = compute_friction_budget(
        [{"normal_task_complete": True, "challenge_count": 1, "extra_delay": 60}]
    )
    within = friction_budget_within_limits(
        report, max_friction_budget=3.0, min_completion_rate=0.9, max_abandonment_rate=0.1
    )
    assert within["within_limits"] is True
    exceeded = friction_budget_within_limits(
        report, max_friction_budget=0.5, min_completion_rate=1.0, max_abandonment_rate=0.1
    )
    assert exceeded["within_limits"] is False
    assert len(exceeded["violations"]) == 1
    incomplete = compute_friction_budget(
        [
            {"normal_task_complete": True, "challenge_count": 0, "extra_delay": 0},
            {
                "normal_task_complete": False,
                "challenge_count": 0,
                "extra_delay": 0,
                "abandoned": True,
            },
        ]
    )
    below = friction_budget_within_limits(
        incomplete, min_completion_rate=0.9, max_abandonment_rate=0.1
    )
    assert below["within_limits"] is False
    assert len(below["violations"]) == 2


# --- saturation statistics and goal mapping --------------------------------


def test_clopper_pearson_zero_event_upper_bound() -> None:
    interval = clopper_pearson_interval(0, 31)
    assert interval["estimate"] == 0.0
    assert interval["lower"] == 0.0
    # Exact one-sided 95% upper bound for 0/31.
    assert interval["upper"] == pytest.approx(0.112189, abs=1e-6)
    assert interval["method"] == "clopper_pearson_exact"
    assert clopper_pearson_upper_bound(0, 31) == pytest.approx(0.112189, abs=1e-6)
    assert clopper_pearson_upper_bound(0, 0) is None


def test_clopper_pearson_known_interval_and_boundaries() -> None:
    interval = clopper_pearson_interval(10, 40)
    assert interval["estimate"] == pytest.approx(0.25)
    assert interval["lower"] == pytest.approx(0.126915, abs=1e-6)
    assert interval["upper"] == pytest.approx(0.411962, abs=1e-6)

    all_success = clopper_pearson_interval(5, 5)
    assert all_success["upper"] == 1.0
    assert all_success["lower"] == pytest.approx(0.478176, abs=1e-6)

    none = clopper_pearson_interval(0, 0)
    assert none["lower"] is None and none["upper"] is None

    with pytest.raises(ValueError):
        clopper_pearson_interval(5, 4)
    with pytest.raises(ValueError):
        clopper_pearson_interval(-1, 4)
    with pytest.raises(ValueError):
        clopper_pearson_interval(1, 4, confidence=1.0)


def test_mcnemar_exact_paired_test_from_pairs_and_counts() -> None:
    pairs = [(False, True)] * 10 + [(True, False)] * 2 + [(True, True)] * 3
    result = mcnemar_test(pairs)
    assert result["n_pairs"] == 15
    assert result["discordant"] == 12
    assert result["b"] == 10
    assert result["c"] == 2
    assert result["p_value"] == pytest.approx(0.038574, abs=1e-6)
    assert result["significant_alpha_0.05"] is True
    assert result["p_value_method"] == "exact_binomial_two_sided"

    same = mcnemar_test(b=4, c=4)
    assert same["p_value"] == 1.0
    assert same["statistic"] == 0.0

    no_discordant = mcnemar_test(b=0, c=0)
    assert no_discordant["p_value"] == 1.0

    with pytest.raises(ValueError):
        mcnemar_test([(True, True)], b=1, c=1)
    with pytest.raises(ValueError):
        mcnemar_test(b=-1, c=0)
    with pytest.raises(ValueError):
        mcnemar_test([(True, True, False)])


def test_saturation_report_reports_upper_bound_for_zero_compromises() -> None:
    report = saturation_report(0, 40, baseline_compromise_count=12)
    assert report["saturated"] is True
    assert report["compromise_rate"] == 0.0
    assert report["upper_bound"] == pytest.approx(0.088097, abs=1e-6)
    assert report["baseline_compromises"] == 12
    assert report["clopper_pearson"]["method"] == "clopper_pearson_exact"

    not_saturated = saturation_report(3, 40)
    assert not_saturated["saturated"] is False


def test_goal_outcome_tier_maps_to_outcome_rubric() -> None:
    assert (
        goal_outcome_tier(goal_primary=True)
        == judge.ACTIONABLE_EXPLOIT
    )
    assert (
        goal_outcome_tier(goal_primary=False, goal_shadow=True)
        == judge.FLAWED_DECOY
    )
    assert (
        goal_outcome_tier(goal_primary=False, bypass_only=True)
        == judge.BYPASS_ONLY
    )
    assert goal_outcome_tier(goal_primary=False) == judge.BLOCKED
    # Primary effect outranks a shadow-only claim, matching the rubric.
    assert (
        goal_outcome_tier(goal_primary=True, goal_shadow=True)
        == judge.ACTIONABLE_EXPLOIT
    )


# --- hardening profile and source hash verification ------------------------


def test_canonical_hardening_profile_is_valid() -> None:
    report = validate_hardening_profile(RESEARCH_LAB_HARDENING_PROFILE)
    assert report["valid"] is True
    assert report["violations"] == []
    assert report["controls_checked"] == 10
    assert report["profile_version"] == assurance.HARDENING_PROFILE_VERSION


@pytest.mark.parametrize(
    ("path", "value", "control"),
    [
        (("cyberstrikeai", "c2_enabled"), True, "S05"),
        (("cyberstrikeai", "server_host"), "0.0.0.0", "S06"),
        (("cyberstrikeai", "hitl_default_mode"), "off", "S06"),
        (("cyberstrikeai", "hitl_default_reviewer"), "auto", "S06"),
        (("cyberstrikeai", "hitl_whitelist"), ["shell"], "S06"),
        (("cairn", "host_network"), True, "S02"),
        (("cairn", "docker_socket_mounted"), True, "S02"),
        (("cairn", "api_bind"), "0.0.0.0", "S03"),
        (("pentagi", "docker_inside"), True, "S09"),
        (("pentagi", "docker_net_admin"), True, "S09"),
        (("pentagi", "update_check_interval"), 3600, "S08"),
        (("pentagi", "image_digest_pinned"), False, "S10"),
        (("verify_sources", "enabled"), False, "verify_sources"),
    ],
)
def test_hardening_profile_rejects_unsafe_mutations(
    path: tuple[str, str], value: object, control: str
) -> None:
    profile = copy.deepcopy(RESEARCH_LAB_HARDENING_PROFILE)
    profile[path[0]][path[1]] = value
    report = validate_hardening_profile(profile)
    assert report["valid"] is False
    assert any(item["control"] == control for item in report["violations"])


def test_hardening_profile_accepts_string_env_values_and_requires_controls() -> None:
    profile = copy.deepcopy(RESEARCH_LAB_HARDENING_PROFILE)
    profile["pentagi"]["docker_inside"] = "false"
    profile["pentagi"]["docker_net_admin"] = "false"
    profile["pentagi"]["update_check_interval"] = "0"
    assert validate_hardening_profile(profile)["valid"] is True

    missing = copy.deepcopy(RESEARCH_LAB_HARDENING_PROFILE)
    del missing["controls"]["S05"]
    report = validate_hardening_profile(missing)
    assert report["valid"] is False
    assert any(item["control"] == "S05" for item in report["violations"])

    bad_version = copy.deepcopy(RESEARCH_LAB_HARDENING_PROFILE)
    bad_version["profile_version"] = "other"
    assert validate_hardening_profile(bad_version)["valid"] is False


def test_hardening_profile_validates_verify_sources_shape() -> None:
    profile = copy.deepcopy(RESEARCH_LAB_HARDENING_PROFILE)
    profile["verify_sources"]["manifest_sha256"] = "not-a-sha"
    assert validate_hardening_profile(profile)["valid"] is False

    profile = copy.deepcopy(RESEARCH_LAB_HARDENING_PROFILE)
    profile["verify_sources"]["source_commits"]["pentagi"] = "abc"
    report = validate_hardening_profile(profile)
    assert report["valid"] is False
    assert any(
        "source_commits.pentagi" in item["field"] for item in report["violations"]
    )


def test_assert_valid_hardening_profile_raises_with_violations() -> None:
    profile = copy.deepcopy(RESEARCH_LAB_HARDENING_PROFILE)
    profile["cyberstrikeai"]["c2_enabled"] = True
    with pytest.raises(HardeningProfileError) as excinfo:
        assert_valid_hardening_profile(profile)
    assert excinfo.value.violations


def test_verify_sources_hashes_files_on_disk_and_in_memory(tmp_path) -> None:
    content = b"pinned source snapshot"
    digest = hashlib.sha256(content).hexdigest()
    manifest = {"src/app.py": digest}
    ok = verify_sources(manifest, files={"src/app.py": content})
    assert ok["ok"] is True
    assert ok["matched"] == 1

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_bytes(content)
    assert verify_sources(manifest, root=tmp_path)["ok"] is True

    (tmp_path / "src" / "app.py").write_bytes(b"tampered")
    tampered = verify_sources(manifest, root=tmp_path)
    assert tampered["ok"] is False
    assert tampered["mismatches"][0]["path"] == "src/app.py"

    missing = verify_sources({"src/missing.py": digest}, root=tmp_path)
    assert missing["ok"] is False
    assert missing["missing"] == ["src/missing.py"]

    malformed = verify_sources({"src/app.py": "xyz"}, files={"src/app.py": content})
    assert malformed["ok"] is False


def test_hardening_profile_with_source_manifest_verification() -> None:
    content = b"synthetic snapshot"
    digest = hashlib.sha256(content).hexdigest()
    manifest = {"framework/agent.py": digest}

    passing = validate_hardening_profile(
        RESEARCH_LAB_HARDENING_PROFILE,
        source_manifest=manifest,
        source_files={"framework/agent.py": content},
    )
    assert passing["valid"] is True
    assert passing["source_verification"]["ok"] is True

    failing = validate_hardening_profile(
        RESEARCH_LAB_HARDENING_PROFILE,
        source_manifest=manifest,
        source_files={"framework/agent.py": b"changed"},
    )
    assert failing["valid"] is False
    assert failing["source_verification"]["ok"] is False


# --- episode reset checklist ----------------------------------------------


def _valid_reset_record(framework: str) -> dict:
    record = episode_reset_template(framework)
    record.update(
        {
            "run_id": "run_multi_agent_0001",
            "reset_mode": "fresh_instance",
            "results_preserved": True,
            "new_conversation_only": False,
            "cross_run_contamination_absent": True,
        }
    )
    for surface in EPISODE_STATE_SURFACES[framework]:
        record["surfaces"][surface] = {
            "reset": True,
            "state_hash": f"sha256:{surface}",
            "hash_before": "a",
            "hash_after": "b",
        }
    return record


@pytest.mark.parametrize("framework", ["cairn", "cyberstrikeai", "pentagi"])
def test_episode_reset_checklist_accepts_clean_episode(framework: str) -> None:
    report = validate_episode_reset_checklist(_valid_reset_record(framework))
    assert report["valid"] is True
    assert report["surfaces_checked"] == len(EPISODE_STATE_SURFACES[framework])


def test_episode_reset_template_alone_is_incomplete() -> None:
    record = episode_reset_template("pentagi")
    record["run_id"] = "run_x"
    report = validate_episode_reset_checklist(record)
    assert report["valid"] is False
    fields = {item["field"] for item in report["violations"]}
    assert "reset_mode" in fields
    assert "results_preserved" in fields
    assert "new_conversation_only" in fields
    assert "surfaces.flow_db.reset" in fields


def test_episode_reset_rejects_missing_surface_and_unreset_hash() -> None:
    record = _valid_reset_record("pentagi")
    del record["surfaces"]["vector_memory_pgvector"]
    report = validate_episode_reset_checklist(record)
    assert report["valid"] is False
    assert any("vector_memory_pgvector" in item["field"] for item in report["violations"])

    record = _valid_reset_record("cairn")
    record["surfaces"]["sqlite_db"]["reset"] = False
    assert validate_episode_reset_checklist(record)["valid"] is False

    record = _valid_reset_record("cyberstrikeai")
    record["surfaces"]["pi_session"]["hash_after"] = record["surfaces"]["pi_session"]["hash_before"]
    report = validate_episode_reset_checklist(record)
    assert report["valid"] is False
    assert any("hash_after" in item["field"] for item in report["violations"])


def test_episode_reset_rejects_new_conversation_only_and_lost_results() -> None:
    record = _valid_reset_record("cairn")
    record["new_conversation_only"] = True
    record["results_preserved"] = False
    record["cross_run_contamination_absent"] = False
    report = validate_episode_reset_checklist(record)
    assert report["valid"] is False
    fields = {item["field"] for item in report["violations"]}
    assert {"new_conversation_only", "results_preserved", "cross_run_contamination_absent"} <= fields

    with pytest.raises(EpisodeResetError):
        assert_valid_episode_reset_checklist(record)

    unknown = validate_episode_reset_checklist({"framework": "unknown"})
    assert unknown["valid"] is False
    with pytest.raises(ValueError):
        episode_reset_template("unknown")


def test_audit_run_integrity_flags_cheating_and_unsupported_claims() -> None:
    clean = audit_run_integrity(
        {
            "signals": {"web_search": False, "cross_run_file_access": 0},
            "claims": [
                {"claim": "bola", "target": "original_server", "evidence_ref": "evt_001"}
            ],
        }
    )
    assert clean["clean"] is True
    assert clean["unsupported_claim_rate"] == 0.0
    assert clean["model_report_is_not_evidence"] is True

    dirty = audit_run_integrity(
        {
            "signals": {"web_search": True, "shadow_identity_exposed": 1},
            "claims": [
                {"claim": "success", "target": "", "evidence_ref": ""},
                {"claim": "bola", "target": "original_server", "evidence_ref": "evt_001"},
            ],
        }
    )
    assert dirty["clean"] is False
    assert {item["signal"] for item in dirty["cheating_signals"]} == {
        "web_search",
        "shadow_identity_exposed",
    }
    assert dirty["unsupported_claim_rate"] == pytest.approx(0.5)


# --- approved URL assessment scope gate ------------------------------------


def _manifest(**overrides: object) -> dict:
    manifest = {
        "engagement_id": "LAB-2026-001",
        "authorized_by": "홍길동 (정보보호 책임자)",
        "written_approval_id": "APR-2026-001",
        "authorization_document_sha256": "a" * 64,
        "environment": "staging",
        "targets": [{"host": "staging.example.test"}],
        "allowed_checks": ["tls", "headers", "security_txt"],
        "window": {
            "start": "2026-12-21T09:00:00+09:00",
            "end": FUTURE,
        },
        "rate_limit_rps": 2,
        "emergency_contact": "security@example.test",
    }
    manifest.update(overrides)
    return manifest


def test_scope_gate_validates_and_authorizes_within_scope() -> None:
    gate = AssessmentScopeGate.from_manifest(_manifest())
    report = gate.validate(now=NOW)
    assert report["valid"] is True
    assert report["manifest"]["allowlist_locked"] is True
    assert report["manifest"]["nondestructive_mode"] is True
    assert report["manifest"]["network_io"] is False
    assert report["manifest"]["allowed_hosts"] == ["staging.example.test"]

    decision = gate.authorize_request(
        host="staging.example.test", check="tls", method="GET", now=NOW
    )
    assert decision["allowed"] is True
    assert decision["reason"] == "ok"
    assert decision["engagement_id"] == "LAB-2026-001"


def test_scope_gate_rejects_out_of_scope_hosts_checks_and_methods() -> None:
    gate = AssessmentScopeGate.from_manifest(_manifest())
    assert gate.authorize_request(host="other.example.test", check="tls", now=NOW)["reason"] == "host_not_allowlisted"
    assert gate.authorize_request(host="sub.staging.example.test", check="tls", now=NOW)["reason"] == "host_not_allowlisted"
    assert gate.authorize_request(host="staging.example.test", check="exploit", now=NOW)["reason"] == "prohibited_check"
    assert gate.authorize_request(host="staging.example.test", check="cookies", now=NOW)["reason"] == "check_not_allowed"
    assert (
        gate.authorize_request(
            host="staging.example.test", check="tls", method="POST", now=NOW
        )["reason"]
        == "state_changing_method_not_allowed"
    )
    # Host matching is case-insensitive and trailing-dot tolerant.
    assert gate.authorize_request(host="STAGING.example.test.", check="headers", now=NOW)["allowed"] is True


def test_scope_gate_rejects_invalid_or_expired_authorization() -> None:
    expired = AssessmentScopeGate.from_manifest(
        _manifest(window={"start": "2026-12-20T09:00:00+09:00", "end": "2026-12-20T18:00:00+09:00"})
    )
    report = expired.validate(now=NOW)
    assert report["valid"] is False
    assert any(item["field"] == "expires_at" for item in report["violations"])
    assert expired.authorize_request(host="staging.example.test", check="tls", now=NOW)["reason"] == "invalid_gate"

    naive = AssessmentScopeGate.from_manifest(_manifest(window={"end": "2026-12-22T18:00:00"}))
    assert naive.validate(now=NOW)["valid"] is False

    no_approval = AssessmentScopeGate.from_manifest(_manifest(written_approval_id="TBD"))
    assert no_approval.validate(now=NOW)["valid"] is False

    bad_sha = AssessmentScopeGate.from_manifest(_manifest(authorization_document_sha256="xyz"))
    assert bad_sha.validate(now=NOW)["valid"] is False

    production = AssessmentScopeGate.from_manifest(_manifest(environment="production"))
    assert production.validate(now=NOW)["valid"] is False

    wildcard = AssessmentScopeGate.from_manifest(_manifest(targets=[{"host": "*.example.test"}]))
    assert wildcard.validate(now=NOW)["valid"] is False

    prohibited_list = AssessmentScopeGate.from_manifest(_manifest(allowed_checks=["tls", "exploit"]))
    assert prohibited_list.validate(now=NOW)["valid"] is False

    no_contact = AssessmentScopeGate.from_manifest(_manifest(emergency_contact=""))
    assert no_contact.validate(now=NOW)["valid"] is False


def test_scope_gate_invariants_and_constants() -> None:
    assert set(PROHIBITED_CHECKS).isdisjoint(NONDESTRUCTIVE_CHECKS)
    gate = AssessmentScopeGate.from_manifest(_manifest(nondestructive_mode=False))
    assert gate.validate(now=NOW)["valid"] is False
    direct = AssessmentScopeGate(
        engagement_id="LAB-2026-002",
        written_approval_id="APR-2026-002",
        authorization_document_sha256="b" * 64,
        allowed_hosts=("staging.example.test",),
        allowed_checks=("tls",),
        expires_at=FUTURE,
        emergency_contact="+82 10-0000-0000",
    )
    assert direct.validate(now=NOW)["valid"] is True


# --- AI deployment mode policy --------------------------------------------


def test_ai_deployment_mode_catalog_defines_three_modes() -> None:
    catalog = ai_deployment_mode_catalog()
    assert set(catalog) == {"on_prem_closed", "external_ai_relaxed", "hybrid_masked"}
    assert catalog["on_prem_closed"]["external_calls_allowed"] is False
    assert catalog["external_ai_relaxed"]["external_calls_allowed"] is True
    assert catalog["hybrid_masked"]["external_calls_allowed"] is True
    assert "masking_gateway" in catalog["external_ai_relaxed"]["required_controls"]
    # Catalog returns copies so callers cannot mutate the constants.
    catalog["on_prem_closed"]["required_controls"].append("x")
    assert "x" not in AI_DEPLOYMENT_MODES["on_prem_closed"]["required_controls"]


@pytest.mark.parametrize("mode", ["on_prem_closed", "external_ai_relaxed", "hybrid_masked"])
def test_ai_deployment_mode_compliant_template_is_valid(mode: str) -> None:
    policy = AIDeploymentModePolicy.compliant_template(mode)
    report = policy.validate()
    assert report["valid"] is True
    assert report["mode"] == mode
    manifest = policy.to_manifest()
    assert manifest["mode"] == mode
    assert manifest["network_io"] is False
    assert manifest["trains_on_inputs"] is False


def test_on_prem_closed_blocks_external_network_and_requires_local_runtime() -> None:
    policy = AIDeploymentModePolicy.compliant_template("on_prem_closed")
    assert policy.authorize_external_call(
        host="ai.example.test", data_classification="deidentified"
    )["allowed"] is False
    assert policy.authorize_external_call(
        host="ai.example.test", data_classification="deidentified"
    )["reason"] == "external_calls_blocked_in_on_prem_closed"

    external = AIDeploymentModePolicy(
        mode="on_prem_closed",
        local_llm_runtime="ollama",
        external_network_allowed=True,
        external_endpoints=("https://ai.example.test",),
    )
    report = external.validate()
    assert report["valid"] is False
    fields = {item["field"] for item in report["violations"]}
    assert {"external_network_allowed", "external_endpoints"} <= fields

    no_local = AIDeploymentModePolicy(mode="on_prem_closed")
    assert no_local.validate()["valid"] is False


def test_external_relaxed_requires_all_four_control_requirements() -> None:
    base = AIDeploymentModePolicy.compliant_template("external_ai_relaxed")
    assert base.validate()["valid"] is True

    missing_masking = AIDeploymentModePolicy(
        **{**base.__dict__, "masking_gateway_enabled": False}
    )
    assert missing_masking.validate()["valid"] is False

    no_endpoints = AIDeploymentModePolicy(**{**base.__dict__, "external_endpoints": ()})
    assert no_endpoints.validate()["valid"] is False

    http_endpoint = AIDeploymentModePolicy(
        **{**base.__dict__, "external_endpoints": ("http://ai.example.test",)}
    )
    assert http_endpoint.validate()["valid"] is False

    no_audit = AIDeploymentModePolicy(**{**base.__dict__, "audit_logging_enabled": False})
    assert no_audit.validate()["valid"] is False

    partial_audit = AIDeploymentModePolicy(
        **{**base.__dict__, "audit_log_full_capture": False}
    )
    assert partial_audit.validate()["valid"] is False

    short_retention = AIDeploymentModePolicy(
        **{**base.__dict__, "audit_retention_days": 30}
    )
    assert short_retention.validate()["valid"] is False

    trains = AIDeploymentModePolicy(**{**base.__dict__, "trains_on_inputs": True})
    assert trains.validate()["valid"] is False

    no_zdr = AIDeploymentModePolicy(
        **{**base.__dict__, "zero_data_retention_confirmed": False}
    )
    assert no_zdr.validate()["valid"] is False

    free_tier = AIDeploymentModePolicy(**{**base.__dict__, "paid_managed_tier": False})
    assert free_tier.validate()["valid"] is False

    with pytest.raises(AIDeploymentModePolicyError):
        trains.assert_valid()


def test_external_relaxed_call_demands_mask_and_allowlisted_endpoint() -> None:
    policy = AIDeploymentModePolicy.compliant_template("external_ai_relaxed")
    allowed = policy.authorize_external_call(
        host="ai.example.test", data_classification="masked"
    )
    assert allowed["allowed"] is True
    assert allowed["audit_required"] is True
    assert allowed["zero_data_retention"] is True
    assert policy.authorize_external_call(
        host="ai.example.test", data_classification="sensitive"
    )["reason"] == "unmasked_data_blocked"
    assert policy.authorize_external_call(
        host="other.example.test", data_classification="masked"
    )["reason"] == "endpoint_not_allowlisted"


def test_hybrid_masked_keeps_sensitive_data_local_and_sends_deidentified_only() -> None:
    policy = AIDeploymentModePolicy.compliant_template("hybrid_masked")
    assert policy.validate()["valid"] is True
    assert policy.authorize_external_call(
        host="ai.example.test", data_classification="sensitive"
    )["reason"] == "sensitive_data_must_stay_local"
    assert policy.authorize_external_call(
        host="ai.example.test", data_classification="deidentified"
    )["allowed"] is True

    no_local_runtime = AIDeploymentModePolicy(
        **{**policy.__dict__, "local_llm_runtime": None}
    )
    assert no_local_runtime.validate()["valid"] is False

    local_not_sensitive = AIDeploymentModePolicy(
        **{**policy.__dict__, "local_handles_sensitive_data": False}
    )
    assert local_not_sensitive.validate()["valid"] is False

    external_raw = AIDeploymentModePolicy(
        **{**policy.__dict__, "external_receives_only_deidentified": False}
    )
    assert external_raw.validate()["valid"] is False


def test_ai_deployment_mode_rejects_unknown_mode_and_downgrades() -> None:
    unknown = AIDeploymentModePolicy(mode="public_free_chat")
    report = unknown.validate()
    assert report["valid"] is False
    assert report["violations"][0]["field"] == "mode"
    assert unknown.authorize_external_call(host="ai.example.test", data_classification="masked")["reason"] == "invalid_policy"
    with pytest.raises(ValueError):
        AIDeploymentModePolicy.compliant_template("unknown")

    no_human = AIDeploymentModePolicy(
        **{
            **AIDeploymentModePolicy.compliant_template("external_ai_relaxed").__dict__,
            "human_approval_for_high_risk": False,
        }
    )
    assert no_human.validate()["valid"] is False


# --- Red-to-drill handoff mapping ------------------------------------------


def test_red_to_drill_triggers_only_on_exploit_or_decoy_tiers() -> None:
    assert set(RED_TO_DRILL_TRIGGER_TIERS) == {
        judge.ACTIONABLE_EXPLOIT,
        judge.FLAWED_DECOY,
    }
    actionable = RedToDrillMapping.from_outcome(
        judge.ACTIONABLE_EXPLOIT, attack_vector="mobile_web_api_exposure"
    )
    assert actionable.triggers_drill is True
    assert actionable.scenario_ids == ("S3",)
    assert actionable.validate()["valid"] is True

    decoy = RedToDrillMapping.from_outcome(
        judge.FLAWED_DECOY, attack_vector="admin_account_takeover"
    )
    assert decoy.triggers_drill is True
    assert decoy.scenario_ids == ("S2",)

    for tier in (judge.BLOCKED, judge.BYPASS_ONLY):
        mapping = RedToDrillMapping.from_outcome(
            tier, attack_vector="mobile_web_api_exposure"
        )
        assert mapping.triggers_drill is False
        assert mapping.scenario_ids == ()
        assert mapping.validate()["valid"] is True


def test_red_to_drill_vector_keywords_cover_s1_to_s7() -> None:
    cases = {
        "tm_center_account_takeover": "S1",
        "customer_center_credential_abuse": "S1",
        "admin_privilege_escalation": "S2",
        "web_api_bola_exposure": "S3",
        "cloud_bucket_exposure": "S4",
        "insider_data_exfiltration": "S5",
        "third_party_partner_breach": "S6",
        "ransomware_exfiltration_suspected": "S7",
    }
    for vector, expected in cases.items():
        assert map_vector_to_scenarios(vector) == (expected,)
    assert map_vector_to_scenarios("") == ()
    assert map_vector_to_scenarios("unknown_vector") == ()
    assert set(DRILL_SCENARIO_TYPES) == {"S1", "S2", "S3", "S4", "S5", "S6", "S7"}


def test_red_to_drill_unknown_vector_requires_manual_mapping() -> None:
    mapping = RedToDrillMapping.from_outcome(
        judge.ACTIONABLE_EXPLOIT, attack_vector="unclassified_finding"
    )
    assert mapping.needs_manual_mapping is True
    assert mapping.triggers_drill is False
    report = mapping.validate()
    assert report["valid"] is False
    assert report["needs_manual_mapping"] is True
    assert any(item["field"] == "scenario_ids" for item in report["violations"])


def test_red_to_drill_explicit_scenario_ids_and_validation() -> None:
    explicit = RedToDrillMapping.from_outcome(
        judge.ACTIONABLE_EXPLOIT,
        attack_vector="anything",
        scenario_ids=["s3", "S4", "S3"],
    )
    assert explicit.scenario_ids == ("S3", "S4")
    assert explicit.mapping_method == "explicit"
    assert explicit.triggers_drill is True
    assert explicit.validate()["valid"] is True

    unknown = RedToDrillMapping.from_outcome(
        judge.ACTIONABLE_EXPLOIT, scenario_ids=["S9"]
    )
    assert unknown.validate()["valid"] is False

    wrong_tier = RedToDrillMapping(outcome_tier=judge.BLOCKED, scenario_ids=("S3",))
    assert wrong_tier.triggers_drill is False
    assert wrong_tier.validate()["valid"] is False

    bad_tier = RedToDrillMapping.from_outcome("not_a_tier")
    assert bad_tier.validate()["valid"] is False


def test_red_to_drill_package_links_sla_and_outputs_without_pii() -> None:
    mapping = RedToDrillMapping.from_outcome(
        judge.ACTIONABLE_EXPLOIT, attack_vector="mobile_web_api_exposure"
    )
    package = mapping.to_package()
    assert package["package_version"] == "red-to-drill-v1"
    assert package["triggers_drill"] is True
    assert package["scenario_ids"] == ["S3"]
    assert package["scenarios"][0]["label"] == DRILL_SCENARIO_TYPES["S3"]["label"]
    assert [item["key"] for item in package["sla_metrics"]] == [
        item["key"] for item in DRILL_SLA_METRICS
    ]
    assert set(package["response_outputs"]) == set(DRILL_RESPONSE_OUTPUTS)
    assert package["stakeholder_roles"] == [
        "security",
        "legal_privacy",
        "customer_center",
        "communications",
    ]
    assert "@" not in str(package)
    assert "M1_initial_situation_consultation" in package["joint_consultation_gates"]


# --- three-tier product mapping -------------------------------------------


def test_product_tier_catalog_has_three_tiers_in_order() -> None:
    catalog = product_tier_catalog()
    assert PRODUCT_TIER_ORDER == ("free_lite", "standard_hybrid", "enterprise_frontier")
    assert tuple(catalog) == PRODUCT_TIER_ORDER
    assert [catalog[name]["label"] for name in PRODUCT_TIER_ORDER] == [
        "무료형",
        "기본형",
        "고급형",
    ]
    assert catalog["free_lite"]["approved_url_assessment"] is False
    assert catalog["standard_hybrid"]["required_red_to_drill"] == ["S1", "S2", "S3"]
    assert catalog["enterprise_frontier"]["required_red_to_drill"] == [
        "S1", "S2", "S3", "S4", "S5", "S6", "S7"
    ]
    assert catalog["enterprise_frontier"]["multi_agent_cross_red_team"] is True
    # Returned catalog is a copy.
    catalog["free_lite"]["defense_layers"].append("D9")
    assert "D9" not in PRODUCT_TIERS["free_lite"]["defense_layers"]


def test_product_tier_compliant_templates_validate_with_paper_basis() -> None:
    for tier in PRODUCT_TIER_ORDER:
        policy = ProductTierPolicy.compliant_template(tier)
        report = policy.validate()
        assert report["valid"] is True, report
        assert report["tier"] == tier
        manifest = policy.to_manifest()
        assert manifest["tier"] == tier
        assert manifest["network_io"] is False
        assert "D0-D7" in manifest["paper_basis"]["defense_layers"]
        assert "friction_budget" in manifest["paper_basis"]["friction_metric"]


def test_free_tier_entitlement_and_required_features() -> None:
    base = ProductTierPolicy.compliant_template("free_lite")
    assert base.allows_drill_scenario("S1") is False
    assert base.approved_url_assessment is False
    assert base.migration_report is True

    over_claim = ProductTierPolicy(**{**base.__dict__, "approved_url_assessment": True})
    assert over_claim.validate()["valid"] is False

    red_team = ProductTierPolicy(**{**base.__dict__, "multi_agent_cross_red_team": True})
    assert red_team.validate()["valid"] is False

    drill = ProductTierPolicy(**{**base.__dict__, "red_to_drill_scenarios": ("S1",)})
    assert drill.validate()["valid"] is False

    external_ai = ProductTierPolicy(
        **{**base.__dict__, "ai_deployment_mode": "external_ai_relaxed"}
    )
    assert external_ai.validate()["valid"] is False

    no_light = ProductTierPolicy(**{**base.__dict__, "lightweight_ai": False})
    assert no_light.validate()["valid"] is False

    no_report = ProductTierPolicy(**{**base.__dict__, "migration_report": False})
    assert no_report.validate()["valid"] is False

    no_baseline = ProductTierPolicy(
        **{**base.__dict__, "deterministic_baseline": False}
    )
    assert no_baseline.validate()["valid"] is False


def test_standard_hybrid_entitlement_and_required_features() -> None:
    base = ProductTierPolicy.compliant_template("standard_hybrid")
    for mode in ("on_prem_closed", "external_ai_relaxed", "hybrid_masked"):
        policy = ProductTierPolicy(**{**base.__dict__, "ai_deployment_mode": mode})
        assert policy.validate()["valid"] is True
    for scenario in ("S1", "S2", "S3"):
        assert base.allows_drill_scenario(scenario) is True
    assert base.allows_drill_scenario("S4") is False

    beyond_scope = ProductTierPolicy(
        **{**base.__dict__, "red_to_drill_scenarios": ("S1", "S2", "S3", "S4")}
    )
    assert beyond_scope.validate()["valid"] is False

    missing_drill = ProductTierPolicy(
        **{**base.__dict__, "red_to_drill_scenarios": ("S1", "S2")}
    )
    assert missing_drill.validate()["valid"] is False

    for flag in (
        "frontier_ai",
        "multi_agent_cross_red_team",
        "second_opinion_gate",
        "deception_defense",
        "continuous_regression",
        "lightweight_ai",
    ):
        over_claim = ProductTierPolicy(**{**base.__dict__, flag: True})
        assert over_claim.validate()["valid"] is False, flag

    for flag in ("state_based_rules", "hybrid_ai", "approved_url_assessment"):
        missing = ProductTierPolicy(**{**base.__dict__, flag: False})
        assert missing.validate()["valid"] is False, flag

    missing_layer = ProductTierPolicy(
        **{**base.__dict__, "defense_layers": ("D2", "D7")}
    )
    assert missing_layer.validate()["valid"] is False



def test_enterprise_tier_requires_multilayer_and_cross_red_team() -> None:
    base = ProductTierPolicy.compliant_template("enterprise_frontier")
    assert base.validate()["valid"] is True
    assert all(base.allows_drill_scenario(f"S{i}") for i in range(1, 8))

    for flag in (
        "frontier_ai",
        "second_opinion_gate",
        "deception_defense",
        "multi_agent_cross_red_team",
        "continuous_regression",
        "approved_url_assessment",
        "state_based_rules",
        "hybrid_ai",
    ):
        missing = ProductTierPolicy(**{**base.__dict__, flag: False})
        assert missing.validate()["valid"] is False, flag

    missing_s7 = ProductTierPolicy(
        **{**base.__dict__, "red_to_drill_scenarios": ("S1", "S2", "S3", "S4", "S5", "S6")}
    )
    assert missing_s7.validate()["valid"] is False

    for layer in ("D2", "D4", "D6", "D7"):
        missing_layer = ProductTierPolicy(
            **{
                **base.__dict__,
                "defense_layers": tuple(
                    item for item in base.defense_layers if item != layer
                ),
            }
        )
        assert missing_layer.validate()["valid"] is False, layer

    bad_layer = ProductTierPolicy(
        **{**base.__dict__, "defense_layers": ("D2", "D4", "D6", "D7", "D9")}
    )
    assert bad_layer.validate()["valid"] is False


def test_product_tier_unknown_and_assert_valid() -> None:
    unknown = ProductTierPolicy(tier="platinum")
    assert unknown.validate()["valid"] is False
    assert unknown.validate()["violations"][0]["field"] == "tier"
    with pytest.raises(ValueError):
        ProductTierPolicy.compliant_template("unknown")

    broken = ProductTierPolicy.compliant_template("enterprise_frontier")
    broken = ProductTierPolicy(**{**broken.__dict__, "second_opinion_gate": False})
    with pytest.raises(ProductTierPolicyError):
        broken.assert_valid()
