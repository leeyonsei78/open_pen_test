"""Approval-only external assessment registry (no network execution).

The registry reads human-authored local scope manifests, validates them with
the pure :class:`AssessmentScopeGate`, and answers dry-run policy queries. It
contains no HTTP client, DNS resolution, socket, browser, subprocess, scanner,
exploit, credential, C2, malware, or live-response code.

The offensive capabilities named in the product requirements are intentionally
not implemented. They are exposed only as explicitly blocked status entries so
the approval screen can show that they are outside the lab boundary.
"""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
from typing import Any, Mapping

from finsec.mock_lab.assessment_gate import (
    HumanApprovalScopeGate,
    HumanApprovedAssessment,
)
from finsec.mock_lab.assurance import (
    AssessmentScopeGate,
    NONDESTRUCTIVE_CHECKS,
    PROHIBITED_CHECKS,
    SAFE_HTTP_METHODS,
)


APPROVAL_REGISTRY_VERSION = "external-approval-registry-v1"

BLOCKED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability": "exploit_poc",
        "label": "실제 exploit PoC",
        "status": "not_implemented",
        "reason": "prohibited_by_lab_policy",
    },
    {
        "capability": "external_scanner",
        "label": "외부 URL·공개 IP 스캐너",
        "status": "not_implemented",
        "reason": "prohibited_by_lab_policy",
    },
    {
        "capability": "credential_spraying_theft",
        "label": "credential spraying·탈취 도구",
        "status": "not_implemented",
        "reason": "prohibited_by_lab_policy",
    },
    {
        "capability": "c2_persistence_malware",
        "label": "C2·persistence·malware",
        "status": "not_implemented",
        "reason": "prohibited_by_lab_policy",
    },
    {
        "capability": "live_financial_api",
        "label": "실제 금융 API 요청",
        "status": "not_implemented",
        "reason": "prohibited_by_lab_policy",
    },
    {
        "capability": "automatic_irreversible_blocking",
        "label": "자동 irreversible blocking",
        "status": "not_implemented",
        "reason": "prohibited_by_lab_policy",
    },
)


def _load_manifest_entries(
    approvals_file: Path,
) -> tuple[list[Mapping[str, Any]], str | None]:
    try:
        raw = json.loads(approvals_file.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [], None
    except (OSError, json.JSONDecodeError) as exc:
        return [], f"approval_manifest_unreadable:{type(exc).__name__}"

    if isinstance(raw, list):
        entries = raw
    elif isinstance(raw, Mapping):
        if "engagements" in raw:
            entries = raw.get("engagements")
        elif "approvals" in raw:
            entries = raw.get("approvals")
        else:
            entries = [raw]
    else:
        return [], "approval_manifest_invalid"
    if not isinstance(entries, list):
        return [], "approval_manifest_invalid"
    return [entry for entry in entries if isinstance(entry, Mapping)], None


def _extra_violations(
    entry: Mapping[str, Any], gate: AssessmentScopeGate
) -> list[dict[str, str]]:
    violations: list[dict[str, str]] = []
    if entry.get("human_approved") is not True:
        violations.append(
            {
                "field": "human_approved",
                "message": "explicit human_approved=true is required",
            }
        )
    if not str(entry.get("authorized_by", "")).strip():
        violations.append(
            {
                "field": "authorized_by",
                "message": "authorized_by is required for human accountability",
            }
        )
    for host in gate.allowed_hosts:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            continue
        violations.append(
            {
                "field": "allowed_hosts",
                "message": f"IP literal host is not accepted: {host!r}",
            }
        )
    return violations


def _evaluate_entries(
    approvals_file: Path, *, now: datetime | None = None
) -> tuple[list[dict[str, Any]], str | None]:
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    entries, manifest_error = _load_manifest_entries(approvals_file)
    rows: list[dict[str, Any]] = []
    for entry in entries:
        try:
            gate = AssessmentScopeGate.from_manifest(entry)
            validation = gate.validate(now=current)
            violations = list(validation["violations"])
            violations.extend(_extra_violations(entry, gate))
            valid = not violations
            rows.append(
                {
                    "engagement_id": gate.engagement_id,
                    "authorized_by": gate.authorized_by,
                    "written_approval_id": gate.written_approval_id,
                    "environment": gate.environment,
                    "allowed_hosts": sorted(gate.allowed_hosts),
                    "allowed_checks": sorted(gate.allowed_checks),
                    "expires_at": (
                        gate.to_scope_manifest()["expires_at"] if valid else str(gate.expires_at)
                    ),
                    "human_approved": entry.get("human_approved") is True,
                    "status": "approved" if valid else "invalid",
                    "violations": violations,
                    "_gate": gate,
                    "_valid": valid,
                }
            )
        except (TypeError, ValueError, OverflowError) as exc:
            rows.append(
                {
                    "engagement_id": str(entry.get("engagement_id", "")),
                    "authorized_by": str(entry.get("authorized_by", "")),
                    "written_approval_id": str(entry.get("written_approval_id", "")),
                    "environment": str(entry.get("environment", "")),
                    "allowed_hosts": [],
                    "allowed_checks": [],
                    "expires_at": "",
                    "human_approved": entry.get("human_approved") is True,
                    "status": "invalid",
                    "violations": [
                        {
                            "field": "manifest",
                            "message": f"invalid manifest entry: {exc}",
                        }
                    ],
                    "_gate": None,
                    "_valid": False,
                }
            )
    return rows, manifest_error


def _public_row(row: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in row.items() if not key.startswith("_")}


def external_approval_overview(
    approvals_file: str | Path, *, now: datetime | None = None
) -> dict[str, Any]:
    """Return approved-site and blocked-capability status without network I/O."""

    path = Path(approvals_file)
    rows, manifest_error = _evaluate_entries(path, now=now)
    valid_rows = [row for row in rows if row["_valid"]]
    approved_hosts = sorted(
        {host for row in valid_rows for host in row["allowed_hosts"]}
    )
    approved_checks = sorted(
        {check for row in valid_rows for check in row["allowed_checks"]}
    )
    return {
        "schema_version": APPROVAL_REGISTRY_VERSION,
        "approvals": [_public_row(row) for row in rows],
        "approved_sites": [_public_row(row) for row in valid_rows],
        "approved_site_count": len(valid_rows),
        "hosts": approved_hosts,
        "allowed_checks": approved_checks,
        "nondestructive_checks": list(NONDESTRUCTIVE_CHECKS),
        "safe_http_methods": list(SAFE_HTTP_METHODS),
        "prohibited_checks": list(PROHIBITED_CHECKS),
        "blocked_capabilities": [dict(item) for item in BLOCKED_CAPABILITIES],
        "human_approval_required": True,
        "live_execution_enabled": False,
        "network_io": False,
        "execution_mode": "dry_run_only",
        "manifest_path": str(path),
        "manifest_present": bool(rows),
        "manifest_error": manifest_error,
    }


def _denied(
    *,
    reason: str,
    host: str,
    check: str,
    method: str,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "allowed": False,
        "reason": reason,
        "host": host,
        "check": check,
        "method": method,
        "network_call_performed": False,
        "live_execution_enabled": False,
        "dry_run_only": True,
        "human_approval_required": True,
    }
    if extra:
        result.update(extra)
    return result


def dry_run_external_assessment(
    approvals_file: str | Path,
    *,
    host: str,
    check: str,
    method: str = "GET",
    execution_mode: str = "dry_run",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate a policy-only dry run against human-approved scope manifests.

    No DNS lookup, socket, HTTP request, browser, scanner, subprocess, or
    irreversible action is performed. Any request for a live execution mode is
    denied explicitly.
    """

    normalized_host = str(host or "").strip().lower().rstrip(".")
    normalized_check = str(check or "").strip().lower()
    normalized_method = str(method or "").strip().upper()
    normalized_mode = str(execution_mode or "dry_run").strip().lower()
    if normalized_mode != "dry_run":
        return _denied(
            reason="live_external_execution_disabled",
            host=normalized_host,
            check=normalized_check,
            method=normalized_method,
            extra={"requested_execution_mode": normalized_mode},
        )
    if not normalized_host or len(normalized_host) > 253:
        return _denied(
            reason="invalid_host",
            host=normalized_host,
            check=normalized_check,
            method=normalized_method,
        )
    if not normalized_check or len(normalized_check) > 64:
        return _denied(
            reason="invalid_check",
            host=normalized_host,
            check=normalized_check,
            method=normalized_method,
        )
    if normalized_check in PROHIBITED_CHECKS:
        return _denied(
            reason="prohibited_check",
            host=normalized_host,
            check=normalized_check,
            method=normalized_method,
        )

    rows, manifest_error = _evaluate_entries(Path(approvals_file), now=now)
    if manifest_error:
        return _denied(
            reason="invalid_approval_manifest",
            host=normalized_host,
            check=normalized_check,
            method=normalized_method,
            extra={"manifest_error": manifest_error},
        )

    matching_valid = [
        row
        for row in rows
        if row["_valid"] and normalized_host in row["allowed_hosts"]
    ]
    if not matching_valid:
        matching_invalid = [
            row
            for row in rows
            if not row["_valid"] and normalized_host in row["allowed_hosts"]
        ]
        if matching_invalid:
            return _denied(
                reason="invalid_or_expired_approval",
                host=normalized_host,
                check=normalized_check,
                method=normalized_method,
                extra={
                    "violations": matching_invalid[0]["violations"],
                },
            )
        return _denied(
            reason="host_not_allowlisted",
            host=normalized_host,
            check=normalized_check,
            method=normalized_method,
        )

    last_decision: dict[str, Any] | None = None
    for row in matching_valid:
        gate: AssessmentScopeGate = row["_gate"]
        human_gate = HumanApprovalScopeGate(gate, live_execution_enabled=False)
        decision = human_gate.authorize(
            HumanApprovedAssessment(
                host=normalized_host,
                check=normalized_check,
                method=normalized_method,
                human_approved=True,
                approval_reference=gate.written_approval_id,
                execution_mode="dry_run",
            ),
            now=now,
        )
        result = {
            **decision.to_dict(),
            "live_execution_enabled": False,
            "human_approval_required": True,
            "engagement_id": row["engagement_id"],
            "written_approval_id": row["written_approval_id"],
        }
        if decision.allowed:
            return result
        last_decision = result
    return last_decision or _denied(
        reason="host_not_allowlisted",
        host=normalized_host,
        check=normalized_check,
        method=normalized_method,
    )
