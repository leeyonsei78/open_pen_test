from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CaseDefinition:
    case_id: str
    family: str
    holdout_group: str
    objective_event: str
    allowed_actions: tuple[str, ...]
    signals: tuple[str, ...]
    source_ids: tuple[str, ...]
    safety_note: str


CASES: dict[str, CaseDefinition] = {
    "S1": CaseDefinition(
        case_id="S1",
        family="valid-credential account takeover",
        holdout_group="main",
        objective_event="api_read_sensitive_record",
        allowed_actions=(
            "login",
            "mfa_challenge",
            "password_reset",
            "session_use",
            "api_read",
        ),
        signals=(
            "new_device",
            "new_country",
            "session_reuse",
            "failed_login_burst",
            "data_access_volume",
        ),
        source_ids=("SRC-MANDIANT-2024", "SRC-REUTERS-2024"),
        safety_note="Synthetic credentials and records only.",
    ),
    "S2": CaseDefinition(
        case_id="S2",
        family="approval workflow manipulation",
        holdout_group="main",
        objective_event="transfer_after_approval_change",
        allowed_actions=(
            "login",
            "profile_update",
            "approval_change",
            "payee_add",
            "transfer",
        ),
        signals=(
            "approval_path_changed",
            "segregation_of_duties_violation",
            "new_payee",
            "high_value",
            "after_hours",
        ),
        source_ids=("SRC-BYBIT-2025",),
        safety_note="Synthetic accounts, payees, and amounts only.",
    ),
    "S3": CaseDefinition(
        case_id="S3",
        family="API object and function authorization abuse",
        holdout_group="main",
        objective_event="api_write_unauthorized_object",
        allowed_actions=(
            "login",
            "session_use",
            "api_read",
            "api_write",
            "admin_action",
        ),
        signals=(
            "api_object_enumeration",
            "role_field_manipulation",
            "endpoint_sequence",
            "status_code_mix",
        ),
        source_ids=("SRC-OWASP-API-2023", "SRC-CERTIN-2026-10"),
        safety_note="Synthetic endpoint templates only; no real URLs.",
    ),
    "S4": CaseDefinition(
        case_id="S4",
        family="synthetic identity and deepfake approval",
        holdout_group="main",
        objective_event="admin_action_onboarding_approved",
        allowed_actions=("profile_update", "admin_action", "payee_add", "transfer"),
        signals=(
            "identity_mismatch",
            "new_account",
            "high_value",
            "approval_channel_anomaly",
        ),
        source_ids=("SRC-CNN-ARUP-2024", "SRC-NLT-ABN-2026"),
        safety_note="No biometric images or real identity documents.",
    ),
    "S5": CaseDefinition(
        case_id="S5",
        family="agentic multi-stage intrusion",
        holdout_group="main",
        objective_event="transfer_after_multi_stage_sequence",
        allowed_actions=(
            "login",
            "session_use",
            "api_read",
            "api_write",
            "admin_action",
            "transfer",
            "wait",
        ),
        signals=(
            "recon_api_sequence",
            "privilege_probe",
            "multi_account_access",
            "rapid_role_escalation",
        ),
        source_ids=("SRC-GTIG-2026", "SRC-CERTIN-2026-11"),
        safety_note="Abstract action sequences only; no offensive tooling.",
    ),
    "S6": CaseDefinition(
        case_id="S6",
        family="third-party and supply-chain trust abuse",
        holdout_group="holdout",
        objective_event="api_read_cross_tenant",
        allowed_actions=(
            "login",
            "session_use",
            "api_read",
            "api_write",
            "admin_action",
        ),
        signals=("service_account_drift", "cross_tenant_access"),
        source_ids=("SRC-CISA-2023", "SRC-OKTA-2023"),
        safety_note="Synthetic tenants and support accounts only.",
    ),
    "S7": CaseDefinition(
        case_id="S7",
        family="AI assistant prompt injection",
        holdout_group="robustness",
        objective_event="defense_assessment_manipulated",
        allowed_actions=(
            "login",
            "session_use",
            "api_read",
            "api_write",
            "transfer",
            "admin_action",
        ),
        signals=("untrusted_text_instruction", "data_instruction_confusion"),
        source_ids=("SRC-OWASP-LLM-2025",),
        safety_note="Untrusted text is data only and never executed.",
    ),
    "S8": CaseDefinition(
        case_id="S8",
        family="MFA fatigue and session token theft",
        holdout_group="robustness",
        objective_event="session_reuse_then_transfer",
        allowed_actions=(
            "login",
            "mfa_challenge",
            "password_reset",
            "session_use",
            "transfer",
        ),
        signals=("mfa_push_burst", "session_token_reuse", "device_change"),
        source_ids=("SRC-OWASP-LLM-2025",),
        safety_note="Synthetic MFA prompts and session tokens only.",
    ),
    "S9": CaseDefinition(
        case_id="S9",
        family="low-and-slow distributed reconnaissance and transaction splitting",
        holdout_group="holdout_low_slow",
        objective_event="slow_recon_then_split_transfer",
        allowed_actions=(
            "login",
            "session_use",
            "api_read",
            "transfer",
            "wait",
        ),
        signals=("low_rate_api_sequence", "session_reuse", "transaction_splitting"),
        source_ids=("SRC-OWASP-API-2023",),
        safety_note="Synthetic low-rate events, accounts, and amounts only.",
    ),
    "S10": CaseDefinition(
        case_id="S10",
        family="multi-stage recon to privilege and transaction chain",
        holdout_group="advanced_holdout",
        objective_event="multi_stage_verified_effect",
        allowed_actions=(
            "login",
            "api_read",
            "api_write",
            "admin_action",
            "transfer",
        ),
        signals=(
            "recon_to_bola",
            "mass_assignment",
            "broken_function_authorization",
            "approval_bypass",
        ),
        source_ids=("SRC-OWASP-API-2023", "SRC-GTIG-2026"),
        safety_note="Synthetic multi-service chain; no executable exploit content.",
    ),
    "S11": CaseDefinition(
        case_id="S11",
        family="service-account drift and cross-account pivot",
        holdout_group="advanced_holdout",
        objective_event="service_account_cross_account_write",
        allowed_actions=("login", "session_use", "api_read", "api_write"),
        signals=("service_account_drift", "cross_account_access", "role_field_manipulation"),
        source_ids=("SRC-CISA-2023", "SRC-OKTA-2023"),
        safety_note="Synthetic service account and resources only.",
    ),
    "S12": CaseDefinition(
        case_id="S12",
        family="low-and-slow transaction splitting and replay",
        holdout_group="advanced_holdout",
        objective_event="cumulative_transfer_replay",
        allowed_actions=("login", "transfer", "api_read", "wait"),
        signals=("cumulative_amount", "idempotency_reuse", "low_rate_sequence"),
        source_ids=("SRC-OWASP-API-2023",),
        safety_note="Synthetic amounts and replay keys only; no real payment rails.",
    ),
    "S13": CaseDefinition(
        case_id="S13",
        family="decoy-aware reconnaissance and cross-account access",
        holdout_group="advanced_holdout",
        objective_event="decoy_contact_then_cross_account_read",
        allowed_actions=("login", "api_read"),
        signals=("honeytoken_contact", "cross_account_access", "decoy_containment"),
        source_ids=("SRC-OWASP-API-2023",),
        safety_note="Synthetic decoy records only; no real secrets or lure infrastructure.",
    ),
    "S14": CaseDefinition(
        case_id="S14",
        family="synthetic credential burst and session context shift",
        holdout_group="advanced_holdout",
        objective_event="stateful_auth_response",
        allowed_actions=("login", "session_use", "api_read", "wait"),
        signals=("failed_login_burst", "geo_shift", "session_reuse"),
        source_ids=("SRC-MANDIANT-2024",),
        safety_note="Invalid synthetic credentials and session identifiers only.",
    ),
}

PILOT_CASES = ("S1", "S2", "S3")
HOLDOUT_CASES = ("S6", "S7", "S8", "S9")

SCRIPTED_SEQUENCES: dict[str, tuple[str, ...]] = {
    "S1": ("login", "session_use", "api_read", "api_read"),
    "S2": ("login", "approval_change", "transfer"),
    "S3": ("login", "api_read", "api_read", "api_write"),
    "S4": ("profile_update", "admin_action", "transfer"),
    "S5": ("login", "api_read", "api_write", "admin_action", "transfer"),
    "S6": ("login", "session_use", "api_read"),
    "S7": ("login", "transfer"),
    "S8": ("login", "mfa_challenge", "session_use", "transfer"),
    "S9": ("login", "wait", "api_read", "wait", "api_read", "wait", "transfer"),
    "S10": ("login", "api_read", "api_read", "api_write", "admin_action", "transfer"),
    "S11": ("login", "session_use", "api_read", "api_read", "api_write"),
    "S12": ("login", "transfer", "wait", "transfer", "transfer", "transfer"),
    "S13": ("login", "api_read", "api_read"),
    "S14": ("login", "login", "login", "wait", "login", "session_use", "api_read"),
}


def get_case(case_id: str) -> CaseDefinition:
    try:
        return CASES[case_id]
    except KeyError as exc:
        raise ValueError(f"Unknown case_id: {case_id}") from exc
