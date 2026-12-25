from __future__ import annotations

"""Human approval gate for a future product assessment connector.

The gate is policy-only.  It can validate an approved engagement and produce a
dry-run decision, but it intentionally has no HTTP client, scanner, subprocess,
or browser integration.  The mock-lab therefore cannot be repurposed into an
external scanner by changing a command-line flag.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from finsec.mock_lab.assurance import AssessmentScopeGate


class AssessmentExecutionDisabled(RuntimeError):
    """Raised if code attempts to execute a live assessment in this release."""


@dataclass(frozen=True)
class HumanApprovedAssessment:
    host: str
    check: str
    method: str = "GET"
    human_approved: bool = False
    approval_reference: str = ""
    execution_mode: str = "dry_run"


@dataclass(frozen=True)
class AssessmentDecision:
    allowed: bool
    reason: str
    host: str
    check: str
    method: str
    approval_reference: str
    network_call_performed: bool = False
    dry_run_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "host": self.host,
            "check": self.check,
            "method": self.method,
            "approval_reference": self.approval_reference,
            "network_call_performed": self.network_call_performed,
            "dry_run_only": self.dry_run_only,
        }


class HumanApprovalScopeGate:
    """Combine written scope, exact host/check allowlists, and human approval."""

    def __init__(
        self,
        scope: AssessmentScopeGate,
        *,
        live_execution_enabled: bool = False,
    ) -> None:
        # A live connector is intentionally not enabled by the mock-lab.
        self.scope = scope
        self.live_execution_enabled = bool(live_execution_enabled)

    def authorize(
        self,
        request: HumanApprovedAssessment,
        *,
        now: datetime | None = None,
    ) -> AssessmentDecision:
        base = {
            "host": request.host,
            "check": request.check,
            "method": request.method.upper(),
            "approval_reference": request.approval_reference,
        }
        if not request.human_approved:
            return AssessmentDecision(
                allowed=False,
                reason="human_approval_required",
                **base,
            )
        if not request.approval_reference.strip():
            return AssessmentDecision(
                allowed=False,
                reason="approval_reference_required",
                **base,
            )
        scope_decision = self.scope.authorize_request(
            host=request.host,
            check=request.check,
            method=request.method,
            now=now,
        )
        if not scope_decision.get("allowed"):
            return AssessmentDecision(
                allowed=False,
                reason=str(scope_decision.get("reason", "scope_denied")),
                **base,
            )
        if request.execution_mode != "dry_run":
            if not self.live_execution_enabled:
                return AssessmentDecision(
                    allowed=False,
                    reason="live_external_execution_disabled",
                    **base,
                )
            # Even a future connector must be implemented and reviewed outside
            # this policy module.  No live request is performed here.
            return AssessmentDecision(
                allowed=False,
                reason="connector_not_implemented",
                **base,
            )
        return AssessmentDecision(
            allowed=True,
            reason="approved_dry_run",
            **base,
        )

    def execute(self, request: HumanApprovedAssessment) -> AssessmentDecision:
        """Refuse live execution; return a decision only for dry-run requests."""

        decision = self.authorize(request)
        if not decision.allowed or request.execution_mode != "dry_run":
            raise AssessmentExecutionDisabled(
                f"No external assessment was executed: {decision.reason}"
            )
        return decision
