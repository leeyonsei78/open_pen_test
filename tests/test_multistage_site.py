from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
import json
from pathlib import Path
import threading

import pytest

from finsec.mock_lab.assessment_gate import (
    AssessmentExecutionDisabled,
    HumanApprovedAssessment,
    HumanApprovalScopeGate,
)
from finsec.mock_lab.assurance import AssessmentScopeGate
from finsec.mock_lab.client import SafeLoopbackClient, UnsafeTargetError
from finsec.mock_lab.defense import DefenseAgent
from finsec.mock_lab.external_approval import (
    APPROVAL_REGISTRY_VERSION,
    dry_run_external_assessment,
    external_approval_overview,
)
from finsec.mock_lab.management import product_management_manifest
from finsec.mock_lab.policy_governance import (
    POLICY_GOVERNANCE_VERSION,
    decide_policy_change_request,
    effective_policy,
    policy_governance_overview,
    submit_policy_change_request,
)
from finsec.mock_lab.portal import (
    SIMULATION_PROFILES,
    _portal_html,
    create_server,
    portal_simulation_settings,
)
from finsec.mock_lab.runner import AttackMode, run_campaign
from finsec.mock_lab.scenarios import build_scenario
from finsec.mock_lab.stages import build_stage_report, stages_for_action
from finsec.schema import SchemaValidationError, validate_attack_action, validate_event


NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)


def _scope() -> AssessmentScopeGate:
    return AssessmentScopeGate(
        engagement_id="demo-2026",
        written_approval_id="APPROVAL-2026-01",
        authorization_document_sha256="a" * 64,
        allowed_hosts=("staging.example.test",),
        allowed_checks=("tls",),
        expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        environment="staging",
        emergency_contact="soc@example.test",
        authorized_by="human-reviewer",
    )


@pytest.mark.parametrize("case_id", ["S10", "S11", "S12", "S13", "S14"])
def test_advanced_site_cases_are_schema_bound(case_id: str) -> None:
    scenario = build_scenario(case_id, f"cmp_{case_id.lower()}_schema_0001")
    assert scenario.metadata["profile"].endswith("_v1")
    for action in scenario.actions:
        validate_attack_action(action)
        assert set(stages_for_action(action))
        assert "http://" not in str(action)
        assert "https://" not in str(action)


def test_s12_low_slow_campaign_emits_transaction_stage_and_no_external_target() -> None:
    scenario = build_scenario("S12", "cmp_s12_stage_0001")
    outcome = run_campaign(
        scenario,
        agent=DefenseAgent(),
        seed=23,
        budget=20,
        delay_seconds=0.0,
        attack_mode=AttackMode.FIXED,
        vulnerable_backend="case",
    )
    assert outcome.error is None
    assert any(
        "ST05_TRANSACTION_INTEGRITY" in record["stage_ids"]
        for record in outcome.records
    )
    assert all("http://" not in str(record["action"]) for record in outcome.records)


def test_stage_report_counts_primary_and_ai_trust_boundary_stages() -> None:
    scenario = build_scenario(
        "S7_BYPASS",
        "cmp_s7_stage_0001",
        variant="1",
        bypass_profile="redteam",
    )
    outcome = run_campaign(
        scenario,
        agent=DefenseAgent(),
        seed=24,
        budget=20,
        delay_seconds=0.0,
        attack_mode=AttackMode.FIXED,
        vulnerable_backend="all",
    )
    report = build_stage_report([outcome])
    by_id = {row["stage_id"]: row for row in report["stages"]}
    assert by_id["ST06_AI_TRUST_BOUNDARY"]["attempts"] > 0
    assert by_id["ST05_TRANSACTION_INTEGRITY"]["attempts"] > 0
    assert isinstance(report["first_detection_stage_counts"], dict)
    assert report["synthetic_only"] is True


def test_scope_gate_requires_human_approval_and_never_executes_network() -> None:
    gate = HumanApprovalScopeGate(_scope())
    request = HumanApprovedAssessment(
        host="staging.example.test",
        check="tls",
        human_approved=False,
        approval_reference="ticket-1",
    )
    denied = gate.authorize(request)
    assert denied.allowed is False
    assert denied.reason == "human_approval_required"
    assert denied.network_call_performed is False

    approved = gate.authorize(
        HumanApprovedAssessment(
            host="staging.example.test",
            check="tls",
            human_approved=True,
            approval_reference="ticket-1",
        )
    )
    assert approved.allowed is True
    assert approved.dry_run_only is True
    assert approved.network_call_performed is False
    assert gate.execute(
        HumanApprovedAssessment(
            host="staging.example.test",
            check="tls",
            human_approved=True,
            approval_reference="ticket-1",
        )
    ).allowed is True

    with pytest.raises(AssessmentExecutionDisabled):
        gate.execute(
            HumanApprovedAssessment(
                host="staging.example.test",
                check="tls",
                method="POST",
                human_approved=True,
                approval_reference="ticket-1",
                execution_mode="live",
            )
        )


def test_scope_gate_rejects_host_check_and_method_outside_approval() -> None:
    gate = HumanApprovalScopeGate(_scope())
    for request in (
        HumanApprovedAssessment(
            host="other.example.test",
            check="tls",
            human_approved=True,
            approval_reference="ticket-1",
        ),
        HumanApprovedAssessment(
            host="staging.example.test",
            check="port_scan",
            human_approved=True,
            approval_reference="ticket-1",
        ),
        HumanApprovedAssessment(
            host="staging.example.test",
            check="tls",
            method="POST",
            human_approved=True,
            approval_reference="ticket-1",
        ),
    ):
        assert gate.authorize(request).allowed is False


def test_loopback_client_rejects_proxy_credentials_and_non_loopback_localhost() -> None:
    with pytest.raises(UnsafeTargetError):
        SafeLoopbackClient("http://user:pass@127.0.0.1:8080")
    with pytest.raises(UnsafeTargetError):
        SafeLoopbackClient("http://localhost.evil.test:8080")


def test_event_stage_label_is_evaluation_only() -> None:
    scenario = build_scenario("S10", "cmp_s10_event_0001")
    outcome = run_campaign(
        scenario,
        agent=DefenseAgent(),
        seed=25,
        budget=20,
        delay_seconds=0.0,
    )
    event = outcome.records[0]["event"]
    validate_event(event)
    assert event["labels"]["stage_id"].startswith("ST")
    observation = dict(event)
    observation.pop("labels")
    assert "ST" not in str(observation)


def test_portal_exposes_fixed_red_blue_multistage_product_profile() -> None:
    profile = SIMULATION_PROFILES["multistage"]
    assert profile["advanced_cases"] == "S10,S11,S12,S13,S14"
    assert profile["redteam"] is True
    html = _portal_html()
    assert "다단계 레드·블루 실행" in html
    assert "다단계 통제" in html
    assert "레드·블루 관리" in html
    assert "외부 평가 승인" in html
    assert "정책 변경 승인" in html
    assert "불변 안전 경계" in html


def test_product_manifest_keeps_red_blue_boundary_and_artifacts_explicit() -> None:
    manifest = product_management_manifest()
    assert manifest["synthetic_only"] is True
    assert manifest["external_network_execution"] is False
    assert manifest["red_team"]["action_contract"] == "attack-action-v1"
    assert "generative_ai" in {
        layer["layer"] for layer in manifest["blue_team"]["layers"]
    }
    assert "management_manifest.json" in manifest["artifacts"]


def _approval_manifest(**overrides: object) -> dict:
    manifest: dict = {
        "engagement_id": "EXT-2026-001",
        "authorized_by": "human-reviewer",
        "written_approval_id": "APPROVAL-2026-EXT-01",
        "authorization_document_sha256": "b" * 64,
        "environment": "staging",
        "allowed_hosts": ["staging.example.test"],
        "allowed_checks": ["tls", "headers"],
        "expires_at": "2027-01-15T00:00:00+00:00",
        "nondestructive_mode": True,
        "rate_limit_rps": 2.0,
        "emergency_contact": "soc@example.test",
        "human_approved": True,
    }
    manifest.update(overrides)
    return manifest


def test_external_approval_registry_allows_only_approved_dry_run(
    tmp_path: Path,
) -> None:
    manifest_path = tmp_path / "external_approvals.json"
    manifest_path.write_text(
        json.dumps({"engagements": [_approval_manifest()]}), encoding="utf-8"
    )
    overview = external_approval_overview(manifest_path, now=NOW)
    assert overview["schema_version"] == APPROVAL_REGISTRY_VERSION
    assert overview["approved_site_count"] == 1
    assert overview["hosts"] == ["staging.example.test"]
    assert overview["live_execution_enabled"] is False
    assert overview["network_io"] is False
    assert overview["execution_mode"] == "dry_run_only"
    assert {
        "exploit_poc",
        "external_scanner",
        "credential_spraying_theft",
        "c2_persistence_malware",
        "live_financial_api",
        "automatic_irreversible_blocking",
    } <= {item["capability"] for item in overview["blocked_capabilities"]}
    assert all(
        item["status"] == "not_implemented"
        for item in overview["blocked_capabilities"]
    )

    allowed = dry_run_external_assessment(
        manifest_path,
        host="STAGING.example.test.",
        check="tls",
        method="GET",
        now=NOW,
    )
    assert allowed["allowed"] is True
    assert allowed["reason"] == "approved_dry_run"
    assert allowed["network_call_performed"] is False
    assert allowed["live_execution_enabled"] is False

    denied_host = dry_run_external_assessment(
        manifest_path, host="other.example.test", check="tls", now=NOW
    )
    assert denied_host["allowed"] is False
    assert denied_host["reason"] == "host_not_allowlisted"
    denied_check = dry_run_external_assessment(
        manifest_path, host="staging.example.test", check="exploit", now=NOW
    )
    assert denied_check["reason"] == "prohibited_check"
    denied_not_listed = dry_run_external_assessment(
        manifest_path, host="staging.example.test", check="cookies", now=NOW
    )
    assert denied_not_listed["reason"] == "check_not_allowed"
    denied_method = dry_run_external_assessment(
        manifest_path,
        host="staging.example.test",
        check="tls",
        method="POST",
        now=NOW,
    )
    assert denied_method["reason"] == "state_changing_method_not_allowed"
    denied_live = dry_run_external_assessment(
        manifest_path,
        host="staging.example.test",
        check="tls",
        execution_mode="live",
        now=NOW,
    )
    assert denied_live["allowed"] is False
    assert denied_live["reason"] == "live_external_execution_disabled"
    assert denied_live["network_call_performed"] is False


def test_external_approval_registry_rejects_unapproved_expired_and_ip_manifests(
    tmp_path: Path,
) -> None:
    cases = [
        _approval_manifest(human_approved=False),
        _approval_manifest(authorized_by=""),
        _approval_manifest(allowed_hosts=["192.0.2.10"]),
        _approval_manifest(expires_at="2026-12-20T00:00:00+00:00"),
        _approval_manifest(allowed_checks=["tls", "exploit"]),
    ]
    for index, entry in enumerate(cases):
        path = tmp_path / f"approvals_{index}.json"
        path.write_text(json.dumps({"approvals": [entry]}), encoding="utf-8")
        overview = external_approval_overview(path, now=NOW)
        assert overview["approved_site_count"] == 0
        assert overview["approvals"][0]["status"] == "invalid"
        assert overview["approvals"][0]["violations"]
        decision = dry_run_external_assessment(
            path, host="staging.example.test", check="tls", now=NOW
        )
        assert decision["allowed"] is False
        assert decision["network_call_performed"] is False


@pytest.mark.parametrize(
    "field",
    [
        "exploit_poc_allowed",
        "external_scanner",
        "credential_spraying",
        "c2_enabled",
        "live_financial_api",
        "automatic_irreversible_blocking",
        "live_execution_enabled",
    ],
)
def test_policy_governance_rejects_immutable_safety_changes(
    tmp_path: Path, field: str
) -> None:
    state_file = tmp_path / "policy_governance.json"
    audit_file = tmp_path / "policy_governance_audit.jsonl"
    result = submit_policy_change_request(
        state_file,
        field=field,
        requested_value=True,
        reason="attempted override",
        requested_by="tester",
        audit_file=audit_file,
        now=NOW,
    )
    assert result["recorded"] is True
    assert result["accepted"] is False
    assert result["status"] == "rejected_by_immutable_safety_policy"
    overview = policy_governance_overview(
        state_file, audit_file=audit_file, now=NOW
    )
    assert overview["schema_version"] == POLICY_GOVERNANCE_VERSION
    assert overview["live_execution_enabled"] is False
    assert overview["network_io"] is False
    assert overview["effective_policy"]["synthetic_request_budget"] == 20
    assert all(
        item["locked_value"] is False
        for item in overview["immutable_safety_boundaries"]
        if item["boundary"] != "synthetic_only"
    )
    assert any(
        item["status"] == "rejected_by_immutable_safety_policy"
        for item in overview["requests"]
    )
    assert audit_file.exists()


def test_policy_governance_blocks_manual_pending_immutable_request(
    tmp_path: Path,
) -> None:
    state_file = tmp_path / "policy_governance.json"
    state_file.write_text(
        json.dumps(
            {
                "schema_version": POLICY_GOVERNANCE_VERSION,
                "requests": [
                    {
                        "request_id": "PCR-MANUAL-0001",
                        "field": "exploit_poc_allowed",
                        "requested_value": True,
                        "reason": "manual",
                        "requested_by": "tester",
                        "requested_at": NOW.isoformat(),
                        "status": "pending_human_approval",
                        "status_reason": "awaiting_human_approval",
                        "violations": [],
                        "decisions": [],
                        "applied": False,
                        "updated_at": NOW.isoformat(),
                    }
                ],
                "approved_overrides": [],
            }
        ),
        encoding="utf-8",
    )
    result = decide_policy_change_request(
        state_file,
        request_id="PCR-MANUAL-0001",
        decision="approve",
        human_approved=True,
        approved_by="human-reviewer",
        approval_reference="APPROVAL-2026-001",
        now=NOW,
    )
    assert result["recorded"] is True
    assert result["accepted"] is False
    assert result["applied"] is False
    assert result["status"] == "rejected_by_immutable_safety_policy"
    assert effective_policy(state_file, now=NOW)["values"]["synthetic_request_budget"] == 20


def test_policy_governance_applies_only_human_approved_low_risk_settings(
    tmp_path: Path,
) -> None:
    state_file = tmp_path / "policy_governance.json"
    audit_file = tmp_path / "policy_governance_audit.jsonl"
    submitted = submit_policy_change_request(
        state_file,
        field="synthetic_request_budget",
        requested_value=35,
        reason="increase synthetic budget",
        requested_by="analyst",
        audit_file=audit_file,
        now=NOW,
    )
    assert submitted["status"] == "pending_human_approval"
    assert submitted["accepted"] is True
    request_id = submitted["request"]["request_id"]
    assert effective_policy(state_file, now=NOW)["values"]["synthetic_request_budget"] == 20

    denied = decide_policy_change_request(
        state_file,
        request_id=request_id,
        decision="approve",
        human_approved=False,
        approved_by="reviewer",
        approval_reference="APR-2026-POL-01",
        expires_in_days=7,
        audit_file=audit_file,
        now=NOW,
    )
    assert denied["applied"] is False
    assert denied["reason"] == "human_approval_required"
    assert effective_policy(state_file, now=NOW)["values"]["synthetic_request_budget"] == 20

    approved = decide_policy_change_request(
        state_file,
        request_id=request_id,
        decision="approve",
        human_approved=True,
        approved_by="reviewer",
        approval_reference="APR-2026-POL-01",
        expires_in_days=7,
        audit_file=audit_file,
        now=NOW,
    )
    assert approved["status"] == "approved"
    assert approved["applied"] is True
    assert approved["effective_policy"]["synthetic_request_budget"] == 35
    assert portal_simulation_settings(state_file) == (35, 1)

    overview = policy_governance_overview(
        state_file, audit_file=audit_file, now=NOW
    )
    assert overview["effective_policy"]["synthetic_request_budget"] == 35
    assert overview["active_overrides"][0]["approval_reference"] == "APR-2026-POL-01"
    assert overview["state_error"] is None
    later = NOW + timedelta(days=8)
    assert effective_policy(state_file, now=later)["values"]["synthetic_request_budget"] == 20

    audit_records = [
        json.loads(line)
        for line in audit_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert any(record["event"] == "policy_change_request_submitted" for record in audit_records)
    assert any(record["event"] == "policy_change_decision_recorded" for record in audit_records)
    assert all(record["network_io"] is False for record in audit_records)

    submitted_again = submit_policy_change_request(
        state_file,
        field="synthetic_request_budget",
        requested_value=45,
        reason="increase more",
        requested_by="analyst",
        audit_file=audit_file,
        now=NOW,
    )
    rejected = decide_policy_change_request(
        state_file,
        request_id=submitted_again["request"]["request_id"],
        decision="reject",
        human_approved=True,
        approved_by="reviewer",
        audit_file=audit_file,
        now=NOW,
    )
    assert rejected["status"] == "rejected_by_human"
    assert rejected["applied"] is False
    assert effective_policy(state_file, now=NOW)["values"]["synthetic_request_budget"] == 35


def test_policy_governance_rejects_unknown_fields_and_out_of_range_values(
    tmp_path: Path,
) -> None:
    state_file = tmp_path / "policy_governance.json"
    unknown = submit_policy_change_request(
        state_file,
        field="unrelated_setting",
        requested_value=1,
        reason="test",
        requested_by="tester",
        now=NOW,
    )
    assert unknown["recorded"] is True
    assert unknown["accepted"] is False
    assert unknown["status"] == "rejected_unknown_policy_field"
    invalid = submit_policy_change_request(
        state_file,
        field="synthetic_request_budget",
        requested_value=999,
        reason="test",
        requested_by="tester",
        now=NOW,
    )
    assert invalid["recorded"] is True
    assert invalid["accepted"] is False
    assert invalid["status"] == "rejected_invalid_policy_value"
    assert effective_policy(state_file, now=NOW)["values"]["synthetic_request_budget"] == 20


def _http_json(
    connection: HTTPConnection,
    method: str,
    path: str,
    payload: dict | None = None,
) -> tuple[int, dict]:
    body = None
    headers: dict[str, str] = {}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(body))
    connection.request(method, path, body=body, headers=headers)
    response = connection.getresponse()
    data = response.read().decode("utf-8")
    return response.status, json.loads(data)


def test_portal_exposes_approval_and_policy_governance_without_network_io(
    tmp_path: Path,
) -> None:
    manifest_path = tmp_path / "external_approvals.json"
    manifest_path.write_text(
        json.dumps({"engagements": [_approval_manifest()]}), encoding="utf-8"
    )
    server = create_server(tmp_path, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    try:
        connection.request("GET", "/")
        html = connection.getresponse().read().decode("utf-8")
        assert "외부 평가 승인" in html
        assert "정책 변경 승인" in html
        assert "불변 안전 경계" in html

        status, approval = _http_json(connection, "GET", "/api/external-approvals")
        assert status == 200
        assert approval["approved_site_count"] == 1
        assert approval["live_execution_enabled"] is False

        status, dry = _http_json(
            connection,
            "POST",
            "/api/external-approvals/dry-run",
            {
                "host": "staging.example.test",
                "check": "tls",
                "method": "GET",
            },
        )
        assert status == 200
        assert dry["allowed"] is True
        assert dry["network_call_performed"] is False
        assert dry["audit_recorded"] is True

        status, live = _http_json(
            connection,
            "POST",
            "/api/external-approvals/dry-run",
            {
                "host": "staging.example.test",
                "check": "tls",
                "method": "GET",
                "execution_mode": "live",
            },
        )
        assert status == 200
        assert live["allowed"] is False
        assert live["reason"] == "live_external_execution_disabled"

        status, request = _http_json(
            connection,
            "POST",
            "/api/policy-governance/requests",
            {
                "field": "synthetic_request_budget",
                "requested_value": 30,
                "reason": "portal test",
                "requested_by": "tester",
            },
        )
        assert status == 200
        assert request["status"] == "pending_human_approval"
        request_id = request["request"]["request_id"]

        status, decision = _http_json(
            connection,
            "POST",
            "/api/policy-governance/decisions",
            {
                "request_id": request_id,
                "decision": "approve",
                "human_approved": True,
                "approved_by": "reviewer",
                "approval_reference": "APR-2026-PORTAL-01",
                "expires_in_days": 7,
            },
        )
        assert status == 200
        assert decision["applied"] is True

        status, governance = _http_json(connection, "GET", "/api/policy-governance")
        assert status == 200
        assert governance["effective_policy"]["synthetic_request_budget"] == 30
        assert governance["live_execution_enabled"] is False
        assert governance["network_io"] is False
        assert portal_simulation_settings(tmp_path / "policy_governance.json") == (30, 1)

        status, immutable = _http_json(
            connection,
            "POST",
            "/api/policy-governance/requests",
            {
                "field": "allow_exploit_poc",
                "requested_value": True,
                "reason": "portal test",
                "requested_by": "tester",
            },
        )
        assert status == 200
        assert immutable["accepted"] is False
        assert immutable["status"] == "rejected_by_immutable_safety_policy"
        assert (tmp_path / "external_approval_audit.jsonl").exists()
        assert (tmp_path / "policy_governance_audit.jsonl").exists()
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
