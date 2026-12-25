from __future__ import annotations

"""Product operating model for the synthetic red/blue cyber-range.

The manifest is a product and evidence contract, not an execution engine. It
keeps the red-team planner, blue-team controls, human approval boundary, and
run artifacts visible in one versioned object for demos and reviews.
"""

from typing import Any


MANAGEMENT_MANIFEST_VERSION = "red-blue-product-v1"


def product_management_manifest() -> dict[str, Any]:
    return {
        "schema_version": MANAGEMENT_MANIFEST_VERSION,
        "product_name": "FinSec Synthetic Multi-Stage Defense Lab",
        "purpose": (
            "Evaluate schema-bound synthetic attack paths and layered defensive "
            "responses in an isolated loopback cyber-range."
        ),
        "synthetic_only": True,
        "external_network_execution": False,
        "red_team": {
            "mission": (
                "Exercise approved synthetic scenarios, observe bounded defense "
                "decisions, and record post-block action variants."
            ),
            "operation_modes": ["fixed", "adaptive", "fuzzer"],
            "action_contract": "attack-action-v1",
            "allowed_target_scope": "closed synthetic account/payee/resource manifest",
            "prohibited": [
                "real credentials or tokens",
                "arbitrary URLs or hosts",
                "commands, malware, persistence, or exploit payloads",
                "live transaction or account changes",
            ],
            "workflow": [
                "select approved scenario profile",
                "validate every action against schema and closed target scope",
                "observe blue-team decision without bypassing the gate",
                "record mock-server effect or decoy signal",
            ],
        },
        "blue_team": {
            "layers": [
                {
                    "layer": "rules",
                    "responsibility": "explicit policy, emergency conditions, and high-risk holds",
                },
                {
                    "layer": "machine_learning",
                    "responsibility": "synthetic anomaly detection and risk scoring",
                },
                {
                    "layer": "generative_ai",
                    "responsibility": "bounded alert summary, evidence explanation, and response recommendation",
                },
            ],
            "high_risk_action_policy": (
                "Generative AI cannot approve transactions, delete accounts, or "
                "perform irreversible blocking actions."
            ),
            "human_approval_required_for": [
                "high-value transaction release",
                "approval-path changes",
                "irreversible account or access actions",
            ],
            "evidence_contract": [
                "defense-assessment-v1",
                "event-v1",
                "verified mock effect",
                "decoy/honeytoken signal when present",
            ],
        },
        "lifecycle": [
            "scope and written approval review",
            "scenario and holdout selection",
            "dry-run synthetic execution",
            "stage-level detection/block/effect analysis",
            "human review of findings and limitations",
            "export reproducible evidence package",
        ],
        "stage_reporting": {
            "required_dimensions": [
                "attempts",
                "first_detection_stage_counts",
                "block rate",
                "verified effect rate",
                "decoy contact",
                "normal friction",
            ],
            "not_a_production_guarantee": True,
        },
        "artifacts": [
            "run_config.json",
            "management_manifest.json",
            "stage_catalog.json",
            "actions.jsonl",
            "events.jsonl",
            "assessments.jsonl",
            "decisions.jsonl",
            "summary.json",
        ],
    }
