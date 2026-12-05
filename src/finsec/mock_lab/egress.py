from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import urlparse


class EgressPolicyError(ValueError):
    """Raised when an external AI/SaaS transfer violates the egress policy."""


@dataclass(frozen=True)
class AIServicePolicy:
    """Declared properties of an approved external AI or SaaS service.

    This object is configuration metadata only. The module never performs
    network calls; it validates what *would* be sent and records an audit
    entry so a separate, reviewed connector can act on it.
    """

    name: str
    host: str
    purpose: str
    certified: bool = True
    paid_managed: bool = True
    trains_on_inputs: bool = False
    retention_days: int = 30
    approved: bool = True

    def validate(self) -> None:
        if not self.approved:
            raise EgressPolicyError(f"{self.name}: service is not approved")
        if not self.certified:
            raise EgressPolicyError(f"{self.name}: missing security certification")
        if not self.paid_managed:
            raise EgressPolicyError(f"{self.name}: paid managed tier is required")
        if self.trains_on_inputs:
            raise EgressPolicyError(
                f"{self.name}: input data must not be used for model training"
            )
        if self.retention_days > 365:
            raise EgressPolicyError(f"{self.name}: retention exceeds one year")


def assert_approved_url(url: str, policies: Iterable[AIServicePolicy]) -> AIServicePolicy:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise EgressPolicyError("External AI calls must use https")
    for policy in policies:
        policy.validate()
        if parsed.hostname == policy.host:
            return policy
    raise EgressPolicyError(f"Host is not in the approved AI service list: {parsed.hostname}")


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _amount_bucket(amount: float) -> str:
    if amount <= 0:
        return "none"
    if amount < 1000:
        return "lt_1k"
    if amount < 5000:
        return "1k_5k"
    if amount < 50000:
        return "5k_50k"
    return "gte_50k"


def minimize_payload(
    event: dict[str, Any],
    assessment: dict[str, Any],
    signals: Iterable[str],
) -> dict[str, Any]:
    """Build the smallest useful payload for an external LLM.

    Raw identifiers, free text, and untrusted content are excluded. Only an
    opaque correlation hash, the event category, risk features, and the
    bounded assessment are sent.
    """

    transaction = event.get("transaction", {}) or {}
    return {
        "data_classification": "synthetic",
        "event_ref": _digest(str(event.get("event_id", ""))),
        "campaign_ref": _digest(str(event.get("campaign_id", ""))),
        "event_type": event.get("event_type"),
        "channel": (event.get("context") or {}).get("channel"),
        "country_present": bool((event.get("context") or {}).get("country")),
        "amount_bucket": _amount_bucket(float(transaction.get("amount", 0) or 0)),
        "signals": sorted(str(item) for item in signals),
        "risk_score": assessment.get("risk_score"),
        "reason_code": assessment.get("reason_code"),
        "recommended_action": assessment.get("recommended_action"),
        "untrusted_text_present": bool(event.get("text")),
        "requires_human_approval": bool(
            assessment.get("requires_human_approval", False)
        ),
    }


def assert_minimized(payload: dict[str, Any]) -> None:
    """Fail closed if a payload contains raw identifiers or free text."""

    forbidden = {"event_id", "campaign_id", "user_id", "account_id", "text"}
    present = forbidden & set(payload)
    if present:
        raise EgressPolicyError(f"Payload contains forbidden fields: {sorted(present)}")
    serialized = json.dumps(payload, ensure_ascii=False)
    if "sess_" in serialized or "usr_" in serialized or "acct_" in serialized:
        raise EgressPolicyError("Payload contains synthetic raw identifiers")


@dataclass
class EgressAudit:
    """Append-only, tamper-evident audit trail for external transfers."""

    service: str
    records: list[dict[str, Any]] = field(default_factory=list)
    _last_hash: str = "0" * 16

    def record(self, payload: dict[str, Any], purpose: str) -> dict[str, Any]:
        assert_minimized(payload)
        serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        payload_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        chain_hash = hashlib.sha256(
            (self._last_hash + payload_hash).encode("utf-8")
        ).hexdigest()[:16]
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "service": self.service,
            "purpose": purpose,
            "payload_sha256": payload_hash,
            "chain_hash": chain_hash,
            "bytes": len(serialized.encode("utf-8")),
            "contains_raw_identifiers": False,
        }
        self.records.append(entry)
        self._last_hash = chain_hash
        return entry

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(item, ensure_ascii=False) for item in self.records)
