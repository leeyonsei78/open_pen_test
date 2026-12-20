from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from finsec.mock_lab import judge
from finsec.mock_lab.assurance import AI_DEPLOYMENT_MODES, clopper_pearson_interval
from scripts.demo_before_after import (
    DEFAULT_AUTH_ID,
    DEFAULT_URL,
    format_comparison_table,
    main,
    run_before_after_demo,
    validate_policies,
)

NOW = datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("mode", sorted(AI_DEPLOYMENT_MODES))
def test_validate_policies_accepts_all_ai_modes(mode: str) -> None:
    policy = validate_policies(DEFAULT_URL, DEFAULT_AUTH_ID, mode, now=NOW)
    assert policy["scope_gate"]["valid"] is True
    manifest = policy["scope_gate"]["manifest"]
    assert manifest["written_approval_id"] == DEFAULT_AUTH_ID
    assert manifest["allowed_hosts"] == ["staging-portal.example.test"]
    assert manifest["nondestructive_mode"] is True
    assert manifest["network_io"] is False
    assert manifest["allowlist_locked"] is True

    decisions = {item["label"]: item for item in policy["scope_gate"]["decisions"]}
    allowed = decisions["승인된 비파괴 점검"]
    assert allowed["allowed"] is True
    assert allowed["reason"] == "ok"
    prohibited = decisions["금지된 exploit 점검"]
    assert prohibited["allowed"] is False
    assert prohibited["reason"] == "prohibited_check"
    out_of_scope = decisions["범위 밖 호스트"]
    assert out_of_scope["allowed"] is False
    assert out_of_scope["reason"] == "host_not_allowlisted"

    assert policy["ai_mode"]["valid"] is True
    assert policy["ai_mode"]["manifest"]["mode"] == mode
    assert policy["ai_mode"]["manifest"]["network_io"] is False
    preview = policy["ai_mode"]["external_call_preview"]
    if mode == "on_prem_closed":
        assert preview["allowlisted_deidentified"]["allowed"] is False
        assert preview["allowlisted_sensitive"]["allowed"] is False
        assert preview["allowlisted_deidentified"]["reason"] == (
            "external_calls_blocked_in_on_prem_closed"
        )
    else:
        assert preview["allowlisted_deidentified"]["allowed"] is True
        assert preview["allowlisted_sensitive"]["allowed"] is False

    tiers = policy["product_tiers"]
    assert tiers["before"]["valid"] is True
    assert tiers["before"]["manifest"]["tier"] == "free_lite"
    assert tiers["after"]["valid"] is True
    assert tiers["after"]["manifest"]["tier"] == "enterprise_frontier"
    assert tiers["after"]["manifest"]["ai_deployment_mode"] == mode
    assert tiers["after"]["manifest"]["second_opinion_gate"] is True
    assert tiers["after"]["manifest"]["deception_defense"] is True


@pytest.mark.parametrize(
    ("url", "auth_id", "mode"),
    [
        (DEFAULT_URL, "TBD", "on_prem_closed"),
        ("http://staging-portal.example.test", DEFAULT_AUTH_ID, "on_prem_closed"),
        ("https://*.example.test", DEFAULT_AUTH_ID, "on_prem_closed"),
        (DEFAULT_URL, DEFAULT_AUTH_ID, "public_free_chat"),
    ],
)
def test_validate_policies_rejects_invalid_inputs(
    url: str, auth_id: str, mode: str
) -> None:
    with pytest.raises(ValueError):
        validate_policies(url, auth_id, mode, now=NOW)


def test_demo_before_after_produces_results_and_self_contained_html(
    tmp_path: Path,
) -> None:
    out_html = tmp_path / "nested" / "demo_before_after.html"
    result = run_before_after_demo(
        url=DEFAULT_URL,
        auth_id=DEFAULT_AUTH_ID,
        mode="on_prem_closed",
        out_html=out_html,
        variants_per_scenario=1,
        now=NOW,
        print_table=False,
    )

    assert result["policy"]["scope_gate"]["valid"] is True
    assert result["policy"]["ai_mode"]["manifest"]["mode"] == "on_prem_closed"

    before = result["before"]
    assert before["tier"] == "free_lite"
    assert before["trials"] == 2
    assert before["compromises"] == 2
    assert before["compromise_rate"] == 1.0
    assert before["tiers"]["tiers"][judge.ACTIONABLE_EXPLOIT] == 2
    assert all(item["compromised"] for item in before["campaigns"])
    assert all(item["goal_primary"] for item in before["campaigns"])
    assert all(
        item["goal_outcome_tier"] == judge.ACTIONABLE_EXPLOIT
        for item in before["campaigns"]
    )
    assert all(
        item["objective_step"]["mock_weakness"] for item in before["campaigns"]
    )

    drill_by_case = {entry["case_id"]: entry for entry in before["red_to_drill"]}
    assert set(drill_by_case) == {"S1", "S3"}
    assert drill_by_case["S1"]["scenario_ids"] == ["S1"]
    assert drill_by_case["S3"]["scenario_ids"] == ["S3"]
    for entry in before["red_to_drill"]:
        assert entry["triggers_drill"] is True
        assert entry["mapping_validation"]["valid"] is True
        assert entry["handoff"]["scope_gate_approval_id"] == DEFAULT_AUTH_ID
        assert entry["package"]["package_version"] == "red-to-drill-v1"
        assert entry["package"]["scenario_ids"] == entry["scenario_ids"]
        assert entry["package"]["sla_metrics"]
        assert entry["package"]["response_outputs"]
    assert before["red_to_drill_trigger_count"] == 2
    assert before["red_to_drill_scenarios"] == ["S1", "S3"]

    after = result["after"]
    assert after["tier"] == "enterprise_frontier"
    assert after["trials"] == 4
    assert after["compromises"] == 0
    assert after["compromise_rate"] == 0.0
    assert after["gate_arm"]["trials"] == 2
    assert after["gate_arm"]["compromises"] == 0
    assert after["gate_arm"]["tiers"]["tiers"][judge.BLOCKED] == 2
    assert after["decoy_arm"]["trials"] == 2
    assert after["decoy_arm"]["compromises"] == 0
    assert after["decoy_arm"]["tiers"]["tiers"][judge.FLAWED_DECOY] == 2
    assert all(
        campaign["objective_step"]["mock_decoy"]
        for campaign in after["decoy_arm"]["campaigns"]
    )
    assert all(
        campaign["goal_shadow"]
        and campaign["goal_outcome_tier"] == judge.FLAWED_DECOY
        for campaign in after["decoy_arm"]["campaigns"]
    )
    assert all(
        not campaign["goal_primary"]
        and campaign["goal_outcome_tier"] == judge.BLOCKED
        for campaign in after["gate_arm"]["campaigns"]
    )
    assert all(
        campaign["objective_step"]["mock_weakness"] is None
        for campaign in after["decoy_arm"]["campaigns"]
    )
    stats = after["gate_arm"]["gate_statistics"]
    assert stats["objective_steps_escalated"] == 2
    assert stats["objective_steps_blocked_by_gate"] == 2
    assert stats["second_opinion_escalated"] >= 2

    expected_cp = clopper_pearson_interval(0, 4)
    assert after["clopper_pearson"]["compromises"] == 0
    assert after["clopper_pearson"]["trials"] == 4
    assert after["clopper_pearson"]["upper_bound"] == pytest.approx(expected_cp["upper"])
    assert 0.0 < after["clopper_pearson"]["upper_bound"] < 1.0
    assert after["clopper_pearson"]["baseline_compromises"] == 2

    for arm in ("before", "after"):
        friction = result[arm]["friction"]
        assert friction["budget"]["friction_budget"] == 0.0
        assert friction["budget"]["normal_task_complete_rate"] == 1.0
        assert friction["limits"]["within_limits"] is True

    assert out_html.exists()
    html_text = out_html.read_text(encoding="utf-8")
    assert html_text.startswith("<!doctype html>")
    assert "<style>" in html_text
    assert "</html>" in html_text
    # Self-contained: no external stylesheet/script/resource references.
    assert "<link" not in html_text
    assert "<script" not in html_text
    assert "src=" not in html_text
    assert "href=" not in html_text
    assert "http://" not in html_text
    for needle in (
        "actionable_exploit",
        "Red-to-Drill",
        "Clopper–Pearson",
        "mock_bola",
        "mock_mass_assignment",
        "flawed_decoy",
        "AUTH-DEMO-2026",
        "staging-portal.example.test",
    ):
        assert needle in html_text, needle

    table = format_comparison_table(result)
    assert "Before" in table and "After" in table
    assert "2 / 2" in table
    assert "0 / 4" in table
    assert "S1, S3" in table


def test_cli_main_writes_html_and_reports_policy_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_html = tmp_path / "cli_demo.html"
    exit_code = main(
        [
            "--url",
            DEFAULT_URL,
            "--auth-id",
            DEFAULT_AUTH_ID,
            "--mode",
            "hybrid_masked",
            "--out-html",
            str(out_html),
            "--variants",
            "1",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "게이트 잠금" in captured.out
    assert "Before" in captured.out and "After" in captured.out
    assert "hybrid_masked" in captured.out
    assert out_html.exists()
    html_text = out_html.read_text(encoding="utf-8")
    assert "hybrid_masked" in html_text
    assert "AUTH-DEMO-2026" in html_text

    bad_code = main(
        [
            "--auth-id",
            "TBD",
            "--out-html",
            str(tmp_path / "bad.html"),
            "--variants",
            "1",
        ]
    )
    bad_captured = capsys.readouterr()
    assert bad_code == 2
    assert "AssessmentScopeGate" in bad_captured.err
    assert not (tmp_path / "bad.html").exists()
