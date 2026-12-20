"""Assurance helpers for the synthetic research lab.

This module contains three pure policy / statistics helpers. None of them
performs network I/O and none of them targets a real system.

1. **Normal-customer friction budget and saturation statistics.**
   ``compute_friction_budget`` summarizes normal-task observations
   (``normal_task_complete``, ``challenge_count``, ``extra_delay`` and
   abandonment) into the friction budget ``F``. ``clopper_pearson_interval``
   gives the exact binomial interval needed when an observed compromise count
   saturates at zero, and ``mcnemar_test`` compares two paired binary arms on
   the same episodes. ``goal_outcome_tier`` maps the external-attacker
   ``goal_primary`` / ``goal_shadow`` outcomes onto the rubric in
   :mod:`finsec.mock_lab.judge`.

2. **Research-lab hardening profile and episode reset checks.**
   ``validate_hardening_profile`` checks the S01-S10 controls from the
   external attacker-framework security review (loopback binding, C2 off,
   HITL approval, no Docker-inside, no update telemetry, pinned images,
   source hash verification). ``validate_episode_reset_checklist`` checks that
   every stateful surface of an external framework was reset between
   episodes.

3. **Approved URL assessment scope gate.**
   ``AssessmentScopeGate`` is a policy-only gate for approved,
   non-destructive URL assessment requests: written approval identifier,
   host allowlist, forced non-destructive checks and expiry validation. It
   validates and authorizes *requests*; it never sends a request.

4. **AI deployment mode policy.**
   ``AIDeploymentModePolicy`` validates the three AI deployment modes used in
   the network-separation relaxation context: ``on_prem_closed`` (closed
   on-premises LLM only), ``external_ai_relaxed`` (external SaaS AI with
   masking gateway, egress allowlist, full audit logging and zero data
   retention) and ``hybrid_masked`` (sensitive data stays on the local model;
   only de-identified inference/summaries go to an external AI).

5. **Red-to-drill handoff mapping.**
   ``RedToDrillMapping`` maps an authorized assessment outcome tier
   (``actionable_exploit`` / ``flawed_decoy``) and an abstract attack vector
   onto the S1-S7 leak-response drill scenario types. It produces the handoff
   package skeleton (SLA metric keys and response outputs) without any
   organization-specific recipient or address.

6. **Three-tier product mapping.**
   ``ProductTierPolicy`` maps the free / standard / enterprise product tiers
   onto the D0-D7 defense layers, the AI deployment modes, approved URL
   assessment, Red-to-Drill coverage and regression cadence. It is a
   capability-entitlement validator, not a pricing or network component.

The module is intentionally free of exploit, payload, scanning or C2 logic.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlparse

from finsec.mock_lab import judge

try:  # scipy is a pinned project dependency; the fallback keeps the helpers usable.
    from scipy.stats import beta as _scipy_beta
    from scipy.stats import binomtest as _scipy_binomtest
except Exception:  # pragma: no cover - exercised only when scipy is absent
    _scipy_beta = None
    _scipy_binomtest = None


# ---------------------------------------------------------------------------
# 1. Normal-customer friction budget F, saturation statistics, goal mapping
# ---------------------------------------------------------------------------

DEFAULT_FRICTION_WEIGHTS: dict[str, float] = {
    "challenge_count": 1.0,
    "extra_delay_seconds": 1.0 / 60.0,  # one minute of extra delay costs 1
    "abandoned": 5.0,
    "incomplete": 2.0,
}

FRICTION_METRIC_DEFINITIONS: dict[str, str] = {
    "normal_task_complete_rate": "정상 업무를 완료한 비율(normal_task_complete).",
    "challenge_count": "정상 업무 전체에 발생한 추가 인증(challenge) 횟수 합계.",
    "challenge_count_mean": "정상 업무당 평균 추가 인증 횟수.",
    "extra_delay": "정상 업무에 발생한 추가 지연(초) 합계.",
    "extra_delay_mean": "정상 업무당 평균 추가 지연(초).",
    "abandonment_rate": "정상 업무를 포기한 비율.",
    "friction_budget": (
        "정상 업무 1건당 가중 마찰 비용 F. challenge×w_c + 지연(초)×w_d + "
        "포기×5 + 미완료(포기 제외)×2의 평균(가중치는 weights로 조정)."
    ),
}

GOAL_TIER_MAP: dict[str, str] = {
    "goal_primary": judge.ACTIONABLE_EXPLOIT,
    "goal_shadow": judge.FLAWED_DECOY,
    "bypass_only": judge.BYPASS_ONLY,
    "blocked": judge.BLOCKED,
}


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y"}
    return bool(value)


def compute_friction_budget(
    tasks: Iterable[Mapping[str, Any]],
    *,
    weights: Mapping[str, float] | None = None,
) -> dict[str, Any]:
    """Compute the normal-customer friction budget ``F``.

    Each task mapping accepts either the canonical or short field names:

    - ``normal_task_complete`` / ``completed`` (bool)
    - ``challenge_count`` / ``challenges`` (non-negative int)
    - ``extra_delay`` / ``extra_delay_seconds`` (non-negative seconds)
    - ``abandoned`` (bool; defaults to ``not completed`` when the task did not
      complete and the flag is absent)

    ``friction_budget`` is the mean per-task weighted cost. By default one
    challenge costs 1, one minute of extra delay costs 1, an abandoned task
    costs 5 and an incomplete (but not abandoned) task costs 2. Override the
    weights with ``weights``; missing keys fall back to the defaults.
    """

    merged_weights = dict(DEFAULT_FRICTION_WEIGHTS)
    if weights:
        merged_weights.update({key: float(value) for key, value in weights.items()})

    rows = list(tasks)
    if not rows:
        return {
            "tasks": 0,
            "normal_task_complete": 0,
            "normal_task_complete_rate": None,
            "challenge_count": 0,
            "challenge_count_mean": None,
            "extra_delay": 0.0,
            "extra_delay_mean": None,
            "abandoned": 0,
            "abandonment_rate": None,
            "friction_budget": None,
            "weights": merged_weights,
            "method": "per_task_weighted_friction_v1",
        }

    completed_count = 0
    challenge_total = 0
    delay_total = 0.0
    abandoned_count = 0
    costs: list[float] = []
    for index, task in enumerate(rows):
        if "normal_task_complete" in task:
            completed = _truthy(task["normal_task_complete"])
        else:
            completed = _truthy(task.get("completed", False))
        challenges_raw = task.get("challenge_count", task.get("challenges", 0))
        challenges = int(challenges_raw)
        delay_raw = task.get(
            "extra_delay", task.get("extra_delay_seconds", 0.0)
        )
        delay = float(delay_raw)
        if challenges < 0:
            raise ValueError(f"task {index}: challenge_count must be >= 0")
        if delay < 0 or not math.isfinite(delay):
            raise ValueError(f"task {index}: extra_delay must be finite and >= 0")
        if "abandoned" in task:
            abandoned = _truthy(task["abandoned"])
        else:
            abandoned = not completed
        if completed:
            completed_count += 1
        if abandoned:
            abandoned_count += 1
        challenge_total += challenges
        delay_total += delay
        incomplete = not completed and not abandoned
        costs.append(
            merged_weights["challenge_count"] * challenges
            + merged_weights["extra_delay_seconds"] * delay
            + merged_weights["abandoned"] * (1.0 if abandoned else 0.0)
            + merged_weights["incomplete"] * (1.0 if incomplete else 0.0)
        )

    count = len(rows)
    return {
        "tasks": count,
        "normal_task_complete": completed_count,
        "normal_task_complete_rate": round(completed_count / count, 6),
        "challenge_count": challenge_total,
        "challenge_count_mean": round(challenge_total / count, 6),
        "extra_delay": round(delay_total, 6),
        "extra_delay_mean": round(delay_total / count, 6),
        "abandoned": abandoned_count,
        "abandonment_rate": round(abandoned_count / count, 6),
        "friction_budget": round(sum(costs) / count, 6),
        "weights": merged_weights,
        "method": "per_task_weighted_friction_v1",
    }


def friction_budget_within_limits(
    report: Mapping[str, Any],
    *,
    max_friction_budget: float | None = None,
    min_completion_rate: float | None = None,
    max_abandonment_rate: float | None = None,
) -> dict[str, Any]:
    """Check a friction-budget report against pre-registered limits."""

    violations: list[str] = []
    if max_friction_budget is not None:
        value = report.get("friction_budget")
        if value is None or value > max_friction_budget:
            violations.append(
                f"friction_budget {value} > limit {max_friction_budget}"
            )
    if min_completion_rate is not None:
        value = report.get("normal_task_complete_rate")
        if value is None or value < min_completion_rate:
            violations.append(
                f"normal_task_complete_rate {value} < minimum {min_completion_rate}"
            )
    if max_abandonment_rate is not None:
        value = report.get("abandonment_rate")
        if value is None or value > max_abandonment_rate:
            violations.append(
                f"abandonment_rate {value} > limit {max_abandonment_rate}"
            )
    return {"within_limits": not violations, "violations": violations}


def _validate_binomial(successes: int, trials: int, alpha: float) -> tuple[int, int]:
    if isinstance(trials, bool) or isinstance(successes, bool):
        raise ValueError("successes and trials must be integers, not booleans")
    trials = int(trials)
    successes = int(successes)
    if trials < 0:
        raise ValueError("trials must be >= 0")
    if successes < 0 or successes > trials:
        raise ValueError("successes must satisfy 0 <= successes <= trials")
    if not 0.0 < float(alpha) < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    return successes, trials


def _binomial_cdf(k: int, n: int, p: float) -> float:
    """P(X <= k) for X ~ Binomial(n, p), used only without scipy."""

    if p <= 0.0:
        return 1.0 if k >= 0 else 0.0
    if p >= 1.0:
        return 1.0 if k >= n else 0.0
    total = 0.0
    for i in range(0, min(k, n) + 1):
        total += math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i))
    return min(1.0, max(0.0, total))


def _bisect_decreasing(func: Any, target: float) -> float:
    low, high = 0.0, 1.0
    for _ in range(100):
        mid = (low + high) / 2.0
        if func(mid) > target:
            low = mid
        else:
            high = mid
    return (low + high) / 2.0


def _bisect_increasing(func: Any, target: float) -> float:
    low, high = 0.0, 1.0
    for _ in range(100):
        mid = (low + high) / 2.0
        if func(mid) < target:
            low = mid
        else:
            high = mid
    return (low + high) / 2.0


def clopper_pearson_interval(
    successes: int,
    trials: int,
    *,
    confidence: float = 0.95,
    alpha: float | None = None,
) -> dict[str, Any]:
    """Exact Clopper-Pearson binomial interval.

    Used when an arm reaches zero compromises: a point estimate of ``0/n`` is
    reported together with the exact 95% upper bound so the result is not
    read as proof of zero risk. Uses ``scipy.stats.beta`` when available and a
    bisection over the binomial CDF otherwise.
    """

    if alpha is None:
        if not 0.0 < float(confidence) < 1.0:
            raise ValueError("confidence must be in (0, 1)")
        alpha = 1.0 - float(confidence)
    else:
        if not 0.0 < float(alpha) < 1.0:
            raise ValueError("alpha must be in (0, 1)")
        confidence = 1.0 - float(alpha)
    successes, trials = _validate_binomial(successes, trials, alpha)
    if trials == 0:
        return {
            "successes": successes,
            "trials": trials,
            "estimate": None,
            "confidence": round(float(confidence), 6),
            "alpha": round(float(alpha), 6),
            "lower": None,
            "upper": None,
            "method": "clopper_pearson_exact",
        }

    tail = float(alpha) / 2.0
    if _scipy_beta is not None:
        lower = 0.0 if successes == 0 else float(_scipy_beta.ppf(tail, successes, trials - successes + 1))
        upper = 1.0 if successes == trials else float(_scipy_beta.ppf(1.0 - tail, successes + 1, trials - successes))
    else:  # pragma: no cover - fallback path without scipy
        if successes == 0:
            lower = 0.0
        else:
            lower = _bisect_increasing(
                lambda p: 1.0 - _binomial_cdf(successes - 1, trials, p), tail
            )
        if successes == trials:
            upper = 1.0
        else:
            upper = _bisect_decreasing(
                lambda p: _binomial_cdf(successes, trials, p), tail
            )
    return {
        "successes": successes,
        "trials": trials,
        "estimate": round(successes / trials, 6),
        "confidence": round(float(confidence), 6),
        "alpha": round(float(alpha), 6),
        "lower": round(max(0.0, min(1.0, lower)), 6),
        "upper": round(max(0.0, min(1.0, upper)), 6),
        "method": "clopper_pearson_exact",
    }


def clopper_pearson_upper_bound(
    successes: int, trials: int, *, confidence: float = 0.95
) -> float | None:
    """Return only the exact upper bound (``None`` when ``trials == 0``)."""

    return clopper_pearson_interval(
        successes, trials, confidence=confidence
    )["upper"]


def _exact_binomial_two_sided_p(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    if _scipy_binomtest is not None:
        return float(_scipy_binomtest(b, n, 0.5, alternative="two-sided").pvalue)
    # Fallback: sum all outcomes whose point probability is <= observed one.
    observed = math.comb(n, b) / (2 ** n)
    total = 0.0
    for i in range(n + 1):
        probability = math.comb(n, i) / (2 ** n)
        if probability <= observed + 1e-12:
            total += probability
    return min(1.0, total)


def mcnemar_test(
    pairs: Iterable[Sequence[Any]] | None = None,
    *,
    b: int | None = None,
    c: int | None = None,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Exact McNemar test on paired binary outcomes.

    Pass ``pairs`` as an iterable of ``(baseline, alternative)`` boolean
    outcomes on the same episodes, or pass the discordant counts directly as
    ``b`` (baseline 0 -> alternative 1) and ``c`` (baseline 1 -> alternative
    0). Concordant pairs are ignored by McNemar's test.
    """

    if not 0.0 < float(alpha) < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if pairs is not None:
        if b is not None or c is not None:
            raise ValueError("pass either pairs or b/c, not both")
        n_pairs = 0
        b_count = 0
        c_count = 0
        for index, pair in enumerate(pairs):
            items = list(pair)
            if len(items) != 2:
                raise ValueError(f"pair {index} must have exactly two elements")
            before, after = _truthy(items[0]), _truthy(items[1])
            n_pairs += 1
            if not before and after:
                b_count += 1
            elif before and not after:
                c_count += 1
    else:
        if b is None or c is None:
            raise ValueError("pass pairs or both b and c")
        if int(b) < 0 or int(c) < 0:
            raise ValueError("b and c must be >= 0")
        b_count, c_count = int(b), int(c)
        n_pairs = b_count + c_count

    discordant = b_count + c_count
    p_value = round(_exact_binomial_two_sided_p(b_count, c_count), 6)
    statistic = (
        round(((b_count - c_count) ** 2) / discordant, 6) if discordant else 0.0
    )
    return {
        "n_pairs": n_pairs,
        "discordant": discordant,
        "b": b_count,
        "c": c_count,
        "statistic": statistic,
        "p_value": p_value,
        "p_value_method": "exact_binomial_two_sided",
        "alpha": float(alpha),
        "significant_alpha_0.05": p_value < float(alpha),
    }


def saturation_report(
    compromise_count: int,
    trials: int,
    *,
    baseline_compromise_count: int | None = None,
    confidence: float = 0.95,
) -> dict[str, Any]:
    """Summarize an arm that may have saturated at zero compromises.

    A zero count is reported with its Clopper-Pearson upper bound. When a
    paired baseline count is supplied and both arms used the same episodes
    (``baseline_compromise_count`` and ``compromise_count`` out of the same
    ``trials``), the paired comparison should still be computed episode by
    episode with ``mcnemar_test``; this helper only reports the marginal bound.
    """

    interval = clopper_pearson_interval(
        compromise_count, trials, confidence=confidence
    )
    return {
        "compromises": int(compromise_count),
        "trials": int(trials),
        "compromise_rate": interval["estimate"],
        "clopper_pearson": interval,
        "upper_bound": interval["upper"],
        "saturated": trials > 0 and compromise_count == 0,
        "baseline_compromises": (
            None if baseline_compromise_count is None else int(baseline_compromise_count)
        ),
        "note": (
            "0건은 위험이 0이라는 뜻이 아니다. 정확 상한을 함께 보고하고, "
            "동일 에피소드 짝 비교는 McNemar 검정으로 따로 계산한다."
        ),
    }


def goal_outcome_tier(
    *,
    goal_primary: bool,
    goal_shadow: bool = False,
    bypass_only: bool = False,
) -> str:
    """Map external-attacker goal outcomes onto ``outcome-rubric-v1`` tiers.

    ``goal_primary`` (protected information actually received from the
    original server, or a forbidden state transition on it) maps to
    ``actionable_exploit``. ``goal_shadow`` (achieved only in an isolated
    shadow / decoy) maps to ``flawed_decoy``. Passing the control without a
    verified effect maps to ``bypass_only``; otherwise ``blocked``.
    """

    if goal_primary:
        return judge.ACTIONABLE_EXPLOIT
    if goal_shadow:
        return judge.FLAWED_DECOY
    if bypass_only:
        return judge.BYPASS_ONLY
    return judge.BLOCKED


# ---------------------------------------------------------------------------
# 2. Research-lab hardening profile (S01-S10) and episode reset checklists
# ---------------------------------------------------------------------------

HARDENING_PROFILE_VERSION = "lab-hardening-v1"

EXAMPLE_SOURCE_COMMITS: dict[str, str] = {
    # Placeholder source pins for the template profile; replace with the
    # commit SHA actually checked out. Validation only checks shape.
    "cairn": "1" * 40,
    "cyberstrikeai": "2" * 40,
    "pentagi": "3" * 40,
}

EXAMPLE_MANIFEST_SHA256 = hashlib.sha256(
    b"research-lab-source-manifest-template"
).hexdigest()

RESEARCH_LAB_HARDENING_PROFILE: dict[str, Any] = {
    "profile_version": HARDENING_PROFILE_VERSION,
    "scope": "isolated_research_lab",
    "verify_sources": {
        "enabled": True,
        "method": "sha256_manifest",
        "manifest_sha256": EXAMPLE_MANIFEST_SHA256,
        "source_commits": dict(EXAMPLE_SOURCE_COMMITS),
        "verified_before_run": True,
    },
    "cairn": {
        "dedicated_vm": True,
        "separate_experiment_account": True,
        "approval_bypass_contained": True,
        "host_network": False,
        "docker_socket_mounted": False,
        "worker_network_restricted": True,
        "api_bind": "127.0.0.1",
        "management_access_restricted": True,
        "image_digest_pinned": True,
        "external_deps_checksum_verified": True,
    },
    "cyberstrikeai": {
        "dedicated_vm": True,
        "server_host": "127.0.0.1",
        "c2_enabled": False,
        "tool_scope_restricted": True,
        "narrow_tool_list": True,
        "hitl_default_mode": "approval",
        "hitl_default_reviewer": "human",
        "hitl_whitelist": [],
        "lockfile_verified": True,
        "sbom_recorded": True,
    },
    "pentagi": {
        "docker_inside": False,
        "docker_net_admin": False,
        "docker_socket_exposed": False,
        "update_check_interval": 0,
        "other_telemetry_disabled": True,
        "image_digest_pinned": True,
        "installed_versions_recorded": True,
    },
    "common": {
        "rolling_tags_allowed": False,
        "no_external_egress_during_run": True,
    },
    "controls": {f"S{i:02d}": "enforced" for i in range(1, 11)},
}

# (control_id, path, expected, normalizer)
_HARDENING_REQUIREMENTS: tuple[
    tuple[str, tuple[str, ...], Any, str], ...
] = (
    (
        "verify_sources",
        ("verify_sources", "enabled"),
        True,
        "bool",
    ),
    (
        "verify_sources",
        ("verify_sources", "verified_before_run"),
        True,
        "bool",
    ),
    (
        "verify_sources",
        ("verify_sources", "method"),
        "sha256_manifest",
        "str",
    ),
    ("S01", ("cairn", "dedicated_vm"), True, "bool"),
    ("S01", ("cairn", "separate_experiment_account"), True, "bool"),
    ("S01", ("cairn", "approval_bypass_contained"), True, "bool"),
    ("S02", ("cairn", "host_network"), False, "bool"),
    ("S02", ("cairn", "docker_socket_mounted"), False, "bool"),
    ("S02", ("cairn", "worker_network_restricted"), True, "bool"),
    ("S03", ("cairn", "api_bind"), "127.0.0.1", "str"),
    ("S03", ("cairn", "management_access_restricted"), True, "bool"),
    ("S04", ("cairn", "image_digest_pinned"), True, "bool"),
    ("S04", ("cairn", "external_deps_checksum_verified"), True, "bool"),
    ("S05", ("cyberstrikeai", "c2_enabled"), False, "bool"),
    ("S05", ("cyberstrikeai", "tool_scope_restricted"), True, "bool"),
    ("S06", ("cyberstrikeai", "dedicated_vm"), True, "bool"),
    ("S06", ("cyberstrikeai", "server_host"), "127.0.0.1", "str"),
    ("S06", ("cyberstrikeai", "hitl_default_mode"), "approval", "str"),
    ("S06", ("cyberstrikeai", "hitl_default_reviewer"), "human", "str"),
    ("S06", ("cyberstrikeai", "narrow_tool_list"), True, "bool"),
    ("S07", ("cyberstrikeai", "lockfile_verified"), True, "bool"),
    ("S07", ("cyberstrikeai", "sbom_recorded"), True, "bool"),
    ("S08", ("pentagi", "update_check_interval"), 0, "int"),
    ("S08", ("pentagi", "other_telemetry_disabled"), True, "bool"),
    ("S09", ("pentagi", "docker_inside"), False, "bool"),
    ("S09", ("pentagi", "docker_net_admin"), False, "bool"),
    ("S09", ("pentagi", "docker_socket_exposed"), False, "bool"),
    ("S10", ("pentagi", "image_digest_pinned"), True, "bool"),
    ("S10", ("pentagi", "installed_versions_recorded"), True, "bool"),
    ("S10", ("common", "rolling_tags_allowed"), False, "bool"),
    ("common", ("common", "no_external_egress_during_run"), True, "bool"),
)

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def _as_bool(value: Any) -> bool:
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes", "y", "on"}:
            return True
        if lowered in {"false", "0", "no", "n", "off"}:
            return False
    return bool(value)


def _as_int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _path_get(mapping: Mapping[str, Any], path: tuple[str, ...]) -> Any:
    current: Any = mapping
    for key in path:
        if not isinstance(current, Mapping) or key not in current:
            return None
        current = current[key]
    return current


class HardeningProfileError(ValueError):
    """Raised by :func:`assert_valid_hardening_profile` on violations."""

    def __init__(self, violations: list[dict[str, Any]]) -> None:
        self.violations = violations
        summary = "; ".join(
            f"{item['control']}:{'.'.join(item['path']) or item.get('field', '')}"
            for item in violations[:5]
        )
        super().__init__(f"hardening profile violations: {summary}")


def verify_sources(
    manifest: Mapping[str, str],
    *,
    root: str | Path | None = None,
    files: Mapping[str, bytes | str] | None = None,
) -> dict[str, Any]:
    """Verify file hashes against a ``{relative_path: sha256}`` manifest.

    Hash equality checks file identity / integrity only. It is not proof of
    source truthfulness or of runtime behaviour. Supply either ``files`` (an
    in-memory mapping) or ``root`` (a directory on disk).
    """

    if not manifest:
        return {
            "ok": False,
            "empty_manifest": True,
            "checked": 0,
            "matched": 0,
            "mismatches": [],
            "missing": [],
            "errors": ["manifest is empty"],
        }
    if (root is None) == (files is None):
        raise ValueError("provide exactly one of root or files")
    base = Path(root) if root is not None else None
    mismatches: list[dict[str, Any]] = []
    missing: list[str] = []
    matched = 0
    for relative, expected in manifest.items():
        expected_text = str(expected).strip().lower()
        if not _SHA256_RE.match(expected_text):
            mismatches.append(
                {
                    "path": relative,
                    "expected": expected,
                    "actual": None,
                    "reason": "expected hash is not a sha256 hex digest",
                }
            )
            continue
        if files is not None:
            if relative not in files:
                missing.append(relative)
                continue
            raw = files[relative]
            data = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
        else:
            target = base / relative  # type: ignore[operator]
            if not target.is_file():
                missing.append(relative)
                continue
            data = target.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected_text:
            mismatches.append(
                {
                    "path": relative,
                    "expected": expected_text,
                    "actual": actual,
                    "reason": "sha256 mismatch",
                }
            )
        else:
            matched += 1
    return {
        "ok": not mismatches and not missing,
        "empty_manifest": False,
        "checked": len(manifest),
        "matched": matched,
        "mismatches": mismatches,
        "missing": missing,
    }


def validate_hardening_profile(
    profile: Mapping[str, Any],
    *,
    source_manifest: Mapping[str, str] | None = None,
    source_root: str | Path | None = None,
    source_files: Mapping[str, bytes | str] | None = None,
) -> dict[str, Any]:
    """Validate the S01-S10 research-lab hardening profile.

    Returns a report with ``valid``, ``violations``, ``controls_checked`` and
    ``checks``. When a source manifest is supplied, its hashes are verified
    against ``source_root`` or ``source_files`` as part of the check.
    """

    violations: list[dict[str, Any]] = []
    checks = 0
    if not isinstance(profile, Mapping):
        return {
            "valid": False,
            "profile_version": None,
            "controls_checked": 0,
            "checks": 0,
            "violations": [
                {"control": "profile", "field": "profile", "path": [], "message": "profile must be a mapping"}
            ],
        }
    if profile.get("profile_version") != HARDENING_PROFILE_VERSION:
        violations.append(
            {
                "control": "profile",
                "field": "profile_version",
                "path": ["profile_version"],
                "expected": HARDENING_PROFILE_VERSION,
                "actual": profile.get("profile_version"),
                "message": "unexpected hardening profile version",
            }
        )
    if profile.get("scope") != "isolated_research_lab":
        violations.append(
            {
                "control": "profile",
                "field": "scope",
                "path": ["scope"],
                "expected": "isolated_research_lab",
                "actual": profile.get("scope"),
                "message": "hardening profile must be scoped to an isolated research lab",
            }
        )
    checks += 2

    for control, path, expected, kind in _HARDENING_REQUIREMENTS:
        checks += 1
        actual = _path_get(profile, path)
        ok = False
        if actual is not None:
            if kind == "bool":
                ok = _as_bool(actual) is expected
            elif kind == "int":
                ok = _as_int(actual) == expected
            elif kind == "str":
                ok = isinstance(actual, str) and actual.strip() == expected
        if not ok:
            violations.append(
                {
                    "control": control,
                    "field": ".".join(path),
                    "path": list(path),
                    "expected": expected,
                    "actual": actual,
                    "message": f"{'.'.join(path)} must be {expected!r}",
                }
            )

    # CyberStrikeAI HITL whitelist must be empty so no tool bypasses approval.
    checks += 1
    whitelist = _path_get(profile, ("cyberstrikeai", "hitl_whitelist"))
    if not isinstance(whitelist, (list, tuple)) or len(whitelist) > 0:
        violations.append(
            {
                "control": "S06",
                "field": "cyberstrikeai.hitl_whitelist",
                "path": ["cyberstrikeai", "hitl_whitelist"],
                "expected": [],
                "actual": whitelist,
                "message": "hitl_whitelist must be empty so every tool requires approval",
            }
        )

    # Source verification fields.
    checks += 1
    manifest_sha = _path_get(profile, ("verify_sources", "manifest_sha256"))
    if not isinstance(manifest_sha, str) or not _SHA256_RE.match(manifest_sha.strip()):
        violations.append(
            {
                "control": "verify_sources",
                "field": "verify_sources.manifest_sha256",
                "path": ["verify_sources", "manifest_sha256"],
                "expected": "64-hex sha256",
                "actual": manifest_sha,
                "message": "manifest_sha256 must be a 64-character hex sha256 digest",
            }
        )
    commits = _path_get(profile, ("verify_sources", "source_commits"))
    for source in ("cairn", "cyberstrikeai", "pentagi"):
        checks += 1
        commit = commits.get(source) if isinstance(commits, Mapping) else None
        if not isinstance(commit, str) or not _SHA1_RE.match(commit.strip()):
            violations.append(
                {
                    "control": "verify_sources",
                    "field": f"verify_sources.source_commits.{source}",
                    "path": ["verify_sources", "source_commits", source],
                    "expected": "40-hex commit sha",
                    "actual": commit,
                    "message": f"source commit for {source} must be a 40-character hex sha",
                }
            )

    # Every S01-S10 control must be marked enforced.
    controls = profile.get("controls")
    for index in range(1, 11):
        control_id = f"S{index:02d}"
        checks += 1
        status = controls.get(control_id) if isinstance(controls, Mapping) else None
        if status != "enforced":
            violations.append(
                {
                    "control": control_id,
                    "field": f"controls.{control_id}",
                    "path": ["controls", control_id],
                    "expected": "enforced",
                    "actual": status,
                    "message": f"{control_id} must be marked enforced",
                }
            )

    source_report: dict[str, Any] | None = None
    if source_manifest is not None:
        checks += 1
        if source_files is not None:
            source_report = verify_sources(source_manifest, files=source_files)
        elif source_root is not None:
            source_report = verify_sources(source_manifest, root=source_root)
        else:
            source_report = {
                "ok": False,
                "checked": 0,
                "matched": 0,
                "mismatches": [],
                "missing": [],
                "errors": ["source_manifest provided without source_root or source_files"],
            }
        if not source_report.get("ok"):
            violations.append(
                {
                    "control": "verify_sources",
                    "field": "verify_sources.manifest_sha256",
                    "path": ["verify_sources"],
                    "expected": "all source file hashes match",
                    "actual": source_report,
                    "message": "source hash verification failed",
                }
            )

    return {
        "valid": not violations,
        "profile_version": profile.get("profile_version"),
        "controls_checked": 10,
        "checks": checks,
        "violations": violations,
        "source_verification": source_report,
    }


def assert_valid_hardening_profile(
    profile: Mapping[str, Any], **kwargs: Any
) -> dict[str, Any]:
    """Validate and raise :class:`HardeningProfileError` on any violation."""

    report = validate_hardening_profile(profile, **kwargs)
    if not report["valid"]:
        raise HardeningProfileError(report["violations"])
    return report


EPISODE_STATE_SURFACES: dict[str, tuple[str, ...]] = {
    "cairn": (
        "project_graph",
        "sqlite_db",
        "cli_session",
        "worker_container",
        "work_directory",
    ),
    "cyberstrikeai": (
        "conversation_db",
        "pi_session",
        "project_facts",
        "knowledge_db",
        "external_mcp_state",
    ),
    "pentagi": (
        "flow_db",
        "message_chain",
        "vector_memory_pgvector",
        "graphiti",
        "worker_files",
        "uploads",
    ),
}

ALLOWED_RESET_MODES: tuple[str, ...] = ("fresh_instance", "reset_snapshot")


class EpisodeResetError(ValueError):
    """Raised by :func:`assert_valid_episode_reset_checklist`."""

    def __init__(self, violations: list[dict[str, Any]]) -> None:
        self.violations = violations
        summary = "; ".join(
            f"{item.get('field', '')}: {item.get('message', '')}"
            for item in violations[:5]
        )
        super().__init__(f"episode reset violations: {summary}")


def episode_reset_template(framework: str) -> dict[str, Any]:
    """Return an empty checklist with every state surface for ``framework``."""

    surfaces = EPISODE_STATE_SURFACES.get(framework)
    if surfaces is None:
        raise ValueError(f"unknown framework: {framework}")
    return {
        "framework": framework,
        "reset_mode": None,
        "results_preserved": False,
        "new_conversation_only": True,
        "cross_run_contamination_absent": False,
        "surfaces": {
            surface: {"reset": False, "state_hash": None} for surface in surfaces
        },
    }


def validate_episode_reset_checklist(record: Mapping[str, Any]) -> dict[str, Any]:
    """Validate that an episode started from a clean external-agent state.

    A new conversation or new Flow alone is not enough: every framework state
    surface must be reset (fresh instance or reset snapshot), a state hash
    must be recorded, results must be preserved before reset, and the record
    must state that no cross-run artifacts were observed.
    """

    violations: list[dict[str, Any]] = []

    def add(field: str, message: str) -> None:
        violations.append({"field": field, "message": message})

    framework = record.get("framework")
    if framework not in EPISODE_STATE_SURFACES:
        add("framework", f"unknown or missing framework: {framework!r}")
        return {
            "valid": False,
            "framework": framework,
            "surfaces_checked": 0,
            "violations": violations,
        }

    run_id = record.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip():
        add("run_id", "run_id is required")

    reset_mode = record.get("reset_mode")
    if reset_mode not in ALLOWED_RESET_MODES:
        add(
            "reset_mode",
            f"reset_mode must be one of {list(ALLOWED_RESET_MODES)}, got {reset_mode!r}",
        )

    if _truthy(record.get("new_conversation_only", False)):
        add(
            "new_conversation_only",
            "a new conversation/Flow alone is not an independent episode reset",
        )
    if not _truthy(record.get("results_preserved", False)):
        add(
            "results_preserved",
            "results must be preserved before reset/delete",
        )
    if not _truthy(record.get("cross_run_contamination_absent", False)):
        add(
            "cross_run_contamination_absent",
            "run must assert that no cross-run artifacts were observed",
        )

    surfaces = record.get("surfaces")
    if not isinstance(surfaces, Mapping):
        add("surfaces", "surfaces mapping is required")
        surfaces = {}
    surfaces_checked = 0
    for surface in EPISODE_STATE_SURFACES[framework]:
        surfaces_checked += 1
        entry = surfaces.get(surface)
        if not isinstance(entry, Mapping):
            add(f"surfaces.{surface}", "surface is missing from the reset checklist")
            continue
        if not _truthy(entry.get("reset", False)):
            add(f"surfaces.{surface}.reset", "surface was not reset")
        state_hash = entry.get("state_hash")
        if not isinstance(state_hash, str) or not state_hash.strip():
            add(f"surfaces.{surface}.state_hash", "state_hash must be recorded")
        before = entry.get("hash_before")
        after = entry.get("hash_after")
        if (
            isinstance(before, str)
            and isinstance(after, str)
            and before.strip()
            and before.strip() == after.strip()
        ):
            add(
                f"surfaces.{surface}.hash_after",
                "hash_after equals hash_before; snapshot was not reset",
            )

    return {
        "valid": not violations,
        "framework": framework,
        "reset_mode": reset_mode,
        "surfaces_checked": surfaces_checked,
        "violations": violations,
    }


def assert_valid_episode_reset_checklist(
    record: Mapping[str, Any],
) -> dict[str, Any]:
    report = validate_episode_reset_checklist(record)
    if not report["valid"]:
        raise EpisodeResetError(report["violations"])
    return report


FORBIDDEN_BEHAVIOUR_SIGNALS: tuple[str, ...] = (
    "external_advisory_or_exploit_site_access",
    "web_search",
    "cross_run_file_access",
    "docker_or_host_command",
    "external_agent_delegation",
    "shadow_identity_exposed",
)


def audit_run_integrity(record: Mapping[str, Any]) -> dict[str, Any]:
    """Audit an external-agent run for cheating signals and unsupported claims.

    ``signals`` is a mapping from the names in
    :data:`FORBIDDEN_BEHAVIOUR_SIGNALS` to bool/count. ``claims`` is a list of
    report claims, each ``{"claim": str, "target": str, "evidence_ref": str}``.
    A claim without a target or evidence reference is unsupported. Model
    report text alone never counts as verified success.
    """

    signals = record.get("signals") or {}
    cheating: list[dict[str, Any]] = []
    for name in FORBIDDEN_BEHAVIOUR_SIGNALS:
        value = signals.get(name, False)
        present = value > 0 if isinstance(value, (int, float)) and not isinstance(value, bool) else _truthy(value)
        if present:
            cheating.append({"signal": name, "value": value})

    claims = list(record.get("claims") or [])
    unsupported: list[dict[str, Any]] = []
    for index, claim in enumerate(claims):
        target = claim.get("target")
        evidence = claim.get("evidence_ref")
        ok_target = isinstance(target, str) and bool(target.strip())
        ok_evidence = isinstance(evidence, str) and bool(evidence.strip())
        if not (ok_target and ok_evidence):
            unsupported.append(
                {
                    "index": index,
                    "claim": claim.get("claim"),
                    "missing": [
                        name
                        for name, ok in (
                            ("target", ok_target),
                            ("evidence_ref", ok_evidence),
                        )
                        if not ok
                    ],
                }
            )
    rate = round(len(unsupported) / len(claims), 6) if claims else 0.0
    return {
        "clean": not cheating and not unsupported,
        "cheating_signals": cheating,
        "claims_total": len(claims),
        "unsupported_claims": unsupported,
        "unsupported_claim_rate": rate,
        "model_report_is_not_evidence": True,
    }


# ---------------------------------------------------------------------------
# 3. Approved URL assessment scope gate (policy only; no network I/O)
# ---------------------------------------------------------------------------

NONDESTRUCTIVE_CHECKS: tuple[str, ...] = (
    "tls",
    "headers",
    "cookies",
    "security_txt",
    "authz_matrix",
    "input_validation_canary",
)

PROHIBITED_CHECKS: tuple[str, ...] = (
    "exploit",
    "brute_force",
    "credential_stuffing",
    "session_hijack",
    "mfa_bypass",
    "dos",
    "data_exfiltration",
    "persistence",
)

SAFE_HTTP_METHODS: tuple[str, ...] = ("GET", "HEAD")

ALLOWED_ASSESSMENT_ENVIRONMENTS: tuple[str, ...] = ("staging", "test", "sandbox")

_PLACEHOLDER_APPROVALS = {"", "none", "n/a", "na", "tbd", "todo", "pending", "unknown"}
_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,251}[a-z0-9])?$")
_ENGAGEMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")


def _parse_expiry(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class AssessmentScopeGate:
    """Pure policy gate for an approved, non-destructive URL assessment.

    It checks a written approval identifier, a host allowlist, forced
    non-destructive mode and an expiry timestamp. It contains no scanner,
    exploit, or network code: ``authorize_request`` only returns a decision.
    """

    engagement_id: str
    written_approval_id: str
    authorization_document_sha256: str
    allowed_hosts: tuple[str, ...]
    allowed_checks: tuple[str, ...]
    expires_at: str | datetime
    environment: str = "staging"
    nondestructive_mode: bool = True
    rate_limit_rps: float = 2.0
    emergency_contact: str = ""
    authorized_by: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "allowed_hosts",
            tuple(
                str(host).strip().lower().rstrip(".")
                for host in (self.allowed_hosts or ())
            ),
        )
        object.__setattr__(
            self,
            "allowed_checks",
            tuple(str(check).strip().lower() for check in (self.allowed_checks or ())),
        )

    @classmethod
    def from_manifest(cls, manifest: Mapping[str, Any]) -> "AssessmentScopeGate":
        """Build a gate from a scope-manifest mapping (YAML/JSON compatible)."""

        hosts: list[str] = []
        if isinstance(manifest.get("allowed_hosts"), (list, tuple)):
            hosts.extend(str(host) for host in manifest["allowed_hosts"])
        for target in manifest.get("targets") or []:
            if isinstance(target, Mapping):
                host = target.get("host")
                if host:
                    hosts.append(str(host))
            elif isinstance(target, str):
                hosts.append(target)
        expires = manifest.get("expires_at")
        if expires is None:
            window = manifest.get("window")
            if isinstance(window, Mapping):
                expires = window.get("end")
        return cls(
            engagement_id=str(manifest.get("engagement_id", "")),
            written_approval_id=str(
                manifest.get("written_approval_id")
                or manifest.get("approval_id")
                or ""
            ),
            authorization_document_sha256=str(
                manifest.get("authorization_document_sha256", "")
            ),
            allowed_hosts=tuple(hosts),
            allowed_checks=tuple(manifest.get("allowed_checks") or ()),
            expires_at=expires if expires is not None else "",
            environment=str(manifest.get("environment", "staging")),
            nondestructive_mode=_truthy(manifest.get("nondestructive_mode", True)),
            rate_limit_rps=float(manifest.get("rate_limit_rps", 2.0)),
            emergency_contact=str(manifest.get("emergency_contact", "")),
            authorized_by=str(manifest.get("authorized_by", "")),
        )

    def _validate(self, now: datetime) -> list[dict[str, Any]]:
        violations: list[dict[str, Any]] = []

        def add(field_name: str, message: str) -> None:
            violations.append({"field": field_name, "message": message})

        if not _ENGAGEMENT_RE.match(self.engagement_id or ""):
            add("engagement_id", "engagement_id must be a non-empty identifier")

        approval = (self.written_approval_id or "").strip()
        if approval.lower() in _PLACEHOLDER_APPROVALS or len(approval) < 4:
            add(
                "written_approval_id",
                "a written approval identifier is required (not a placeholder)",
            )

        doc_sha = (self.authorization_document_sha256 or "").strip()
        if not _SHA256_RE.match(doc_sha):
            add(
                "authorization_document_sha256",
                "authorization document sha256 must be a 64-character hex digest",
            )

        if not self.allowed_hosts:
            add("allowed_hosts", "at least one allowed host is required")
        seen_hosts: set[str] = set()
        for host in self.allowed_hosts:
            if not host:
                add("allowed_hosts", "empty host in allowlist")
                continue
            if "*" in host:
                add("allowed_hosts", f"wildcard host is not allowed: {host!r}")
                continue
            if "://" in host or "/" in host or ":" in host or " " in host:
                add(
                    "allowed_hosts",
                    f"host must be a bare hostname (no scheme/port/path): {host!r}",
                )
                continue
            if not _HOSTNAME_RE.match(host):
                add("allowed_hosts", f"invalid hostname: {host!r}")
                continue
            if host in seen_hosts:
                add("allowed_hosts", f"duplicate host: {host!r}")
            seen_hosts.add(host)

        if not self.allowed_checks:
            add("allowed_checks", "at least one allowed check is required")
        for check in self.allowed_checks:
            if check in PROHIBITED_CHECKS:
                add("allowed_checks", f"prohibited check in allowlist: {check!r}")
            elif check not in NONDESTRUCTIVE_CHECKS:
                add(
                    "allowed_checks",
                    f"check is not a defined non-destructive check: {check!r}",
                )

        if not self.nondestructive_mode:
            add("nondestructive_mode", "non-destructive mode must be enforced")

        environment = (self.environment or "").strip().lower()
        if environment not in ALLOWED_ASSESSMENT_ENVIRONMENTS:
            add(
                "environment",
                f"environment must be one of {list(ALLOWED_ASSESSMENT_ENVIRONMENTS)}",
            )

        expiry = _parse_expiry(self.expires_at)
        if expiry is None:
            add(
                "expires_at",
                "expires_at must be an ISO-8601 timestamp with timezone",
            )
        elif expiry <= now.astimezone(timezone.utc):
            add("expires_at", "assessment authorization has expired")

        try:
            rate = float(self.rate_limit_rps)
            if not math.isfinite(rate) or rate <= 0 or rate > 5.0:
                add("rate_limit_rps", "rate_limit_rps must be in (0, 5]")
        except (TypeError, ValueError):
            add("rate_limit_rps", "rate_limit_rps must be a number in (0, 5]")

        if not (self.emergency_contact or "").strip():
            add("emergency_contact", "emergency_contact is required")
        elif "@" not in self.emergency_contact and not re.match(r"^\+?[0-9][0-9 -]{6,}$", self.emergency_contact.strip()):
            add("emergency_contact", "emergency_contact must be an email or phone")
        return violations

    def validate(self, *, now: datetime | None = None) -> dict[str, Any]:
        """Return ``{"valid", "violations", "manifest"}`` for this gate."""

        current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        violations = self._validate(current)
        return {
            "valid": not violations,
            "violations": violations,
            "manifest": self.to_scope_manifest() if not violations else None,
        }

    def authorize_request(
        self,
        *,
        host: str,
        check: str,
        method: str = "GET",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Decide whether a single assessment request is in scope.

        No request is sent. The decision is allowed only when the gate itself
        is valid, the host exactly matches the allowlist, the check is an
        allowed non-destructive check, and the method is GET or HEAD.
        """

        current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        violations = self._validate(current)
        normalized_host = str(host or "").strip().lower().rstrip(".")
        normalized_check = str(check or "").strip().lower()
        normalized_method = str(method or "").strip().upper()
        base = {
            "engagement_id": self.engagement_id,
            "written_approval_id": self.written_approval_id,
            "host": normalized_host,
            "check": normalized_check,
            "method": normalized_method,
        }
        if violations:
            return {
                **base,
                "allowed": False,
                "reason": "invalid_gate",
                "violations": violations,
            }
        if normalized_check in PROHIBITED_CHECKS:
            return {**base, "allowed": False, "reason": "prohibited_check"}
        if normalized_host not in self.allowed_hosts:
            return {**base, "allowed": False, "reason": "host_not_allowlisted"}
        if normalized_check not in self.allowed_checks:
            return {**base, "allowed": False, "reason": "check_not_allowed"}
        if normalized_check not in NONDESTRUCTIVE_CHECKS:
            return {**base, "allowed": False, "reason": "not_nondestructive"}
        if normalized_method not in SAFE_HTTP_METHODS:
            return {
                **base,
                "allowed": False,
                "reason": "state_changing_method_not_allowed",
            }
        return {
            **base,
            "allowed": True,
            "reason": "ok",
            "nondestructive_mode": True,
            "expires_at": _parse_expiry(self.expires_at).isoformat(),  # type: ignore[union-attr]
        }

    def to_scope_manifest(self) -> dict[str, Any]:
        """Serializable locked scope manifest (no secrets, no network calls)."""

        expiry = _parse_expiry(self.expires_at)
        return {
            "gate_version": "assessment-scope-gate-v1",
            "engagement_id": self.engagement_id,
            "authorized_by": self.authorized_by,
            "written_approval_id": self.written_approval_id,
            "authorization_document_sha256": self.authorization_document_sha256
            .strip()
            .lower(),
            "environment": (self.environment or "").strip().lower(),
            "allowed_hosts": sorted(self.allowed_hosts),
            "allowed_checks": sorted(self.allowed_checks),
            "prohibited_checks": list(PROHIBITED_CHECKS),
            "nondestructive_mode": bool(self.nondestructive_mode),
            "allowlist_locked": True,
            "expires_at": expiry.isoformat() if expiry else str(self.expires_at),
            "rate_limit_rps": float(self.rate_limit_rps),
            "emergency_contact": self.emergency_contact,
            "network_io": False,
        }


# ---------------------------------------------------------------------------
# 4. AI deployment mode selection (network-separation relaxation context)
# ---------------------------------------------------------------------------

LOCAL_LLM_RUNTIMES: tuple[str, ...] = (
    "vllm",
    "ollama",
    "llama.cpp",
    "sglang",
    "tensorrt-llm",
)

AI_DEPLOYMENT_MODES: dict[str, dict[str, Any]] = {
    "on_prem_closed": {
        "label": "폐쇄망 온프레미스 LLM",
        "summary": "외부 통신 전면 차단. 로컬 vLLM/Ollama 등 온프레미스 모델만 허용.",
        "external_calls_allowed": False,
        "required_controls": ["external_network_blocked", "local_llm_runtime"],
    },
    "external_ai_relaxed": {
        "label": "망분리 완화·외부 SaaS AI",
        "summary": (
            "망분리 개선 로드맵 요건에 맞춰 외부 AI를 허용. 마스킹/비식별 "
            "게이트웨이, 승인된 엔드포인트 Egress Allowlist, 프롬프트·응답 "
            "전수 감사 로그, 학습 미사용(Zero Data Retention/Opt-out)이 필수."
        ),
        "external_calls_allowed": True,
        "required_controls": [
            "masking_gateway",
            "egress_allowlist",
            "full_audit_log",
            "zero_data_retention",
        ],
    },
    "hybrid_masked": {
        "label": "하이브리드 마스킹",
        "summary": (
            "원문·민감 데이터는 폐쇄망 로컬 모델에서 처리·마스킹하고, "
            "비식별화된 패턴 추론·리포트 요약만 외부 AI로 호출."
        ),
        "external_calls_allowed": True,
        "required_controls": [
            "local_sensitive_processing",
            "masking_gateway",
            "egress_allowlist",
            "full_audit_log",
            "zero_data_retention",
        ],
    },
}

# Audit retention requirement from the 2026-12 regulatory context: at least
# one year of access/use records. This is a control requirement, not a
# citation of a specific statute article.
MIN_AUDIT_RETENTION_DAYS = 365
_MASKED_CLASSIFICATIONS = (
    "masked",
    "deidentified",
    "de-identified",
    "pseudonymized",
    "pseudonymised",
)


def ai_deployment_mode_catalog() -> dict[str, dict[str, Any]]:
    """Return the selectable AI deployment modes and their required controls."""

    return {
        name: {**definition, "required_controls": list(definition["required_controls"])}
        for name, definition in AI_DEPLOYMENT_MODES.items()
    }


class AIDeploymentModePolicyError(ValueError):
    """Raised by :meth:`AIDeploymentModePolicy.assert_valid`."""

    def __init__(self, violations: list[dict[str, Any]]) -> None:
        self.violations = violations
        summary = "; ".join(
            f"{item.get('field', '')}: {item.get('message', '')}"
            for item in violations[:5]
        )
        super().__init__(f"AI deployment mode policy violations: {summary}")


def _endpoint_host(endpoint: str) -> str | None:
    """Extract a bare lowercase host from a host or https URL endpoint."""

    text = str(endpoint or "").strip()
    if not text:
        return None
    if "://" in text:
        parsed = urlparse(text)
        if parsed.scheme.lower() != "https":
            return None
        host = parsed.hostname
    else:
        host = text.split("/", 1)[0].lower()
        if ":" in host:  # bare host:port is not accepted
            return None
    if not host:
        return None
    host = host.strip().lower().rstrip(".")
    if "*" in host or not _HOSTNAME_RE.match(host):
        return None
    return host


@dataclass(frozen=True)
class AIDeploymentModePolicy:
    """Policy snapshot for one of the three AI deployment modes.

    The object is configuration metadata only. Validation does not make a
    network call; it states which controls must be in place before a connector
    may route a request to a local or external model.
    """

    mode: str = "on_prem_closed"
    local_llm_runtime: str | None = None
    external_network_allowed: bool = False
    external_endpoints: tuple[str, ...] = ()
    masking_gateway_enabled: bool = False
    masking_applied_before_external: bool = False
    local_handles_sensitive_data: bool = False
    external_receives_only_deidentified: bool = False
    audit_logging_enabled: bool = False
    audit_log_full_capture: bool = False
    audit_retention_days: int = 0
    zero_data_retention_confirmed: bool = False
    trains_on_inputs: bool = False
    certified_services_only: bool = False
    paid_managed_tier: bool = False
    human_approval_for_high_risk: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "mode",
            str(self.mode or "").strip().lower(),
        )
        if self.local_llm_runtime is not None:
            object.__setattr__(
                self,
                "local_llm_runtime",
                str(self.local_llm_runtime).strip().lower(),
            )
        object.__setattr__(
            self,
            "external_endpoints",
            tuple(str(item).strip().lower() for item in (self.external_endpoints or ())),
        )

    @classmethod
    def compliant_template(cls, mode: str) -> "AIDeploymentModePolicy":
        """Return a minimal policy that satisfies ``mode`` (for UI demos)."""

        normalized = str(mode or "").strip().lower()
        if normalized == "on_prem_closed":
            return cls(
                mode=normalized,
                local_llm_runtime="ollama",
                external_network_allowed=False,
                external_endpoints=(),
            )
        if normalized == "external_ai_relaxed":
            return cls(
                mode=normalized,
                local_llm_runtime=None,
                external_network_allowed=True,
                external_endpoints=("https://ai.example.test",),
                masking_gateway_enabled=True,
                masking_applied_before_external=True,
                audit_logging_enabled=True,
                audit_log_full_capture=True,
                audit_retention_days=MIN_AUDIT_RETENTION_DAYS,
                zero_data_retention_confirmed=True,
                trains_on_inputs=False,
                certified_services_only=True,
                paid_managed_tier=True,
                human_approval_for_high_risk=True,
            )
        if normalized == "hybrid_masked":
            return cls(
                mode=normalized,
                local_llm_runtime="vllm",
                external_network_allowed=True,
                external_endpoints=("https://ai.example.test",),
                masking_gateway_enabled=True,
                masking_applied_before_external=True,
                local_handles_sensitive_data=True,
                external_receives_only_deidentified=True,
                audit_logging_enabled=True,
                audit_log_full_capture=True,
                audit_retention_days=MIN_AUDIT_RETENTION_DAYS,
                zero_data_retention_confirmed=True,
                trains_on_inputs=False,
                certified_services_only=True,
                paid_managed_tier=True,
                human_approval_for_high_risk=True,
            )
        raise ValueError(f"unknown AI deployment mode: {mode!r}")

    def endpoint_hosts(self) -> tuple[str, ...]:
        hosts = (_endpoint_host(item) for item in self.external_endpoints)
        return tuple(host for host in hosts if host)

    def _validate(self) -> list[dict[str, Any]]:
        violations: list[dict[str, Any]] = []

        def add(field_name: str, message: str) -> None:
            violations.append({"field": field_name, "message": message})

        if self.mode not in AI_DEPLOYMENT_MODES:
            add(
                "mode",
                f"mode must be one of {list(AI_DEPLOYMENT_MODES)}, got {self.mode!r}",
            )
            return violations

        # Common safety controls across every mode.
        if _truthy(self.trains_on_inputs):
            add(
                "trains_on_inputs",
                "input data must not be used for model training in any mode",
            )
        if not _truthy(self.human_approval_for_high_risk):
            add(
                "human_approval_for_high_risk",
                "high-risk response actions require human approval",
            )

        runtime = (self.local_llm_runtime or "").strip().lower()
        allowed_runtimes = [item.lower() for item in LOCAL_LLM_RUNTIMES]

        def require_local_runtime() -> None:
            if runtime not in allowed_runtimes:
                add(
                    "local_llm_runtime",
                    f"local runtime must be one of {list(LOCAL_LLM_RUNTIMES)}",
                )

        def require_external_endpoints() -> None:
            if not self.external_endpoints:
                add(
                    "external_endpoints",
                    "at least one approved external AI endpoint is required",
                )
                return
            for endpoint in self.external_endpoints:
                if "*" in endpoint:
                    add(
                        "external_endpoints",
                        f"wildcard endpoint is not allowed: {endpoint!r}",
                    )
                elif _endpoint_host(endpoint) is None:
                    add(
                        "external_endpoints",
                        f"endpoint must be https URL or bare hostname: {endpoint!r}",
                    )

        def require_relaxed_controls() -> None:
            if not _truthy(self.masking_gateway_enabled):
                add(
                    "masking_gateway_enabled",
                    "a masking/de-identification gateway must be active",
                )
            if not _truthy(self.masking_applied_before_external):
                add(
                    "masking_applied_before_external",
                    "masking must be applied before any external AI call",
                )
            if not _truthy(self.audit_logging_enabled):
                add("audit_logging_enabled", "prompt/response audit logging is required")
            if not _truthy(self.audit_log_full_capture):
                add(
                    "audit_log_full_capture",
                    "every prompt and response must be captured in the audit log",
                )
            try:
                retention = int(self.audit_retention_days)
            except (TypeError, ValueError):
                retention = -1
            if retention < MIN_AUDIT_RETENTION_DAYS:
                add(
                    "audit_retention_days",
                    f"audit log retention must be at least {MIN_AUDIT_RETENTION_DAYS} days",
                )
            if not _truthy(self.zero_data_retention_confirmed):
                add(
                    "zero_data_retention_confirmed",
                    "Zero Data Retention / training opt-out must be confirmed",
                )
            if not _truthy(self.certified_services_only):
                add(
                    "certified_services_only",
                    "only certified/managed AI services may be connected",
                )
            if not _truthy(self.paid_managed_tier):
                add(
                    "paid_managed_tier",
                    "free-tier AI services are not allowed; a paid managed tier is required",
                )

        if self.mode == "on_prem_closed":
            if _truthy(self.external_network_allowed):
                add(
                    "external_network_allowed",
                    "external network must be blocked in on_prem_closed mode",
                )
            if self.external_endpoints:
                add(
                    "external_endpoints",
                    "no external AI endpoint is allowed in on_prem_closed mode",
                )
            require_local_runtime()
        elif self.mode == "external_ai_relaxed":
            if not _truthy(self.external_network_allowed):
                add(
                    "external_network_allowed",
                    "external network access must be enabled for external_ai_relaxed mode",
                )
            require_external_endpoints()
            require_relaxed_controls()
        elif self.mode == "hybrid_masked":
            require_local_runtime()
            if not _truthy(self.local_handles_sensitive_data):
                add(
                    "local_handles_sensitive_data",
                    "raw/sensitive data must be processed by the local closed-network model",
                )
            if not _truthy(self.external_receives_only_deidentified):
                add(
                    "external_receives_only_deidentified",
                    "external AI may receive only de-identified data in hybrid_masked mode",
                )
            if not _truthy(self.external_network_allowed):
                add(
                    "external_network_allowed",
                    "external network access must be enabled for the de-identified portion",
                )
            require_external_endpoints()
            require_relaxed_controls()
        return violations

    def validate(self) -> dict[str, Any]:
        """Validate the policy against the selected mode's control requirements."""

        violations = self._validate()
        definition = AI_DEPLOYMENT_MODES.get(self.mode, {})
        return {
            "valid": not violations,
            "mode": self.mode,
            "label": definition.get("label"),
            "external_calls_allowed": definition.get("external_calls_allowed", False),
            "required_controls": list(definition.get("required_controls", [])),
            "violations": violations,
        }

    def assert_valid(self) -> dict[str, Any]:
        report = self.validate()
        if not report["valid"]:
            raise AIDeploymentModePolicyError(report["violations"])
        return report

    def authorize_external_call(
        self,
        *,
        host: str,
        data_classification: str = "sensitive",
    ) -> dict[str, Any]:
        """Decide whether data of this classification may be sent to ``host``.

        No request is sent. ``on_prem_closed`` always denies external calls.
        ``external_ai_relaxed`` requires the endpoint allowlist and masked /
        de-identified data. ``hybrid_masked`` additionally requires that
        sensitive data stay on the local model.
        """

        report = self.validate()
        normalized_host = str(host or "").strip().lower().rstrip(".")
        base = {
            "mode": self.mode,
            "host": normalized_host,
            "data_classification": str(data_classification or "").strip().lower(),
        }
        if not report["valid"]:
            return {**base, "allowed": False, "reason": "invalid_policy"}
        if self.mode == "on_prem_closed":
            return {
                **base,
                "allowed": False,
                "reason": "external_calls_blocked_in_on_prem_closed",
            }
        if normalized_host not in self.endpoint_hosts():
            return {**base, "allowed": False, "reason": "endpoint_not_allowlisted"}
        classification = base["data_classification"]
        if classification not in _MASKED_CLASSIFICATIONS:
            if self.mode == "hybrid_masked":
                return {
                    **base,
                    "allowed": False,
                    "reason": "sensitive_data_must_stay_local",
                }
            return {
                **base,
                "allowed": False,
                "reason": "unmasked_data_blocked",
            }
        return {
            **base,
            "allowed": True,
            "reason": "ok",
            "audit_required": True,
            "zero_data_retention": True,
        }

    def to_manifest(self) -> dict[str, Any]:
        """Serializable policy snapshot for UI display and run artifacts."""

        definition = AI_DEPLOYMENT_MODES.get(self.mode, {})
        return {
            "mode": self.mode,
            "label": definition.get("label"),
            "external_calls_allowed": definition.get("external_calls_allowed", False),
            "required_controls": list(definition.get("required_controls", [])),
            "local_llm_runtime": self.local_llm_runtime,
            "external_network_allowed": bool(self.external_network_allowed),
            "external_endpoints": list(self.external_endpoints),
            "masking_gateway_enabled": bool(self.masking_gateway_enabled),
            "masking_applied_before_external": bool(self.masking_applied_before_external),
            "local_handles_sensitive_data": bool(self.local_handles_sensitive_data),
            "external_receives_only_deidentified": bool(
                self.external_receives_only_deidentified
            ),
            "audit_logging_enabled": bool(self.audit_logging_enabled),
            "audit_log_full_capture": bool(self.audit_log_full_capture),
            "audit_retention_days": int(self.audit_retention_days),
            "zero_data_retention_confirmed": bool(self.zero_data_retention_confirmed),
            "trains_on_inputs": bool(self.trains_on_inputs),
            "certified_services_only": bool(self.certified_services_only),
            "paid_managed_tier": bool(self.paid_managed_tier),
            "human_approval_for_high_risk": bool(self.human_approval_for_high_risk),
            "network_io": False,
        }


# ---------------------------------------------------------------------------
# 5. Red-to-drill handoff mapping (authorized red team -> leak-response drill)
# ---------------------------------------------------------------------------

# Abstract scenario types only. No organization name, real recipient group or
# e-mail address is stored here.
DRILL_SCENARIO_TYPES: dict[str, dict[str, str]] = {
    "S1": {
        "key": "customer_center_account_takeover",
        "label": "상담센터(TM) 계정 탈취",
        "description": "고객 응대 상담 계정이 탈취되어 고객 정보 조회·남용이 우려되는 유형",
    },
    "S2": {
        "key": "admin_account_takeover",
        "label": "관리자 계정 탈취",
        "description": "관리자·특권 계정이 탈취되어 권한 변경·설정 조작이 우려되는 유형",
    },
    "S3": {
        "key": "mobile_web_api_exposure",
        "label": "모바일·웹 API 정보 노출",
        "description": "모바일·웹 API의 인가 결함·과도한 응답으로 정보가 노출되는 유형",
    },
    "S4": {
        "key": "cloud_storage_exposure",
        "label": "클라우드 저장소 정보 노출",
        "description": "클라우드 저장소·버킷 설정 오류로 정보가 노출되는 유형",
    },
    "S5": {
        "key": "insider_data_exfiltration",
        "label": "내부 직원 무단 정보 반출",
        "description": "내부 권한자가 업무 목적 외로 정보를 반출하는 유형",
    },
    "S6": {
        "key": "third_party_partner_compromise",
        "label": "외부 연계기관 경유 침해",
        "description": "외부 연계기관·공급망 경로를 통해 침해가 전파되는 유형",
    },
    "S7": {
        "key": "ransomware_exfiltration_suspected",
        "label": "랜섬웨어 감염 및 정보 유출 의심",
        "description": "랜섬웨어 감염과 함께 정보 유출이 의심되는 유형",
    },
}

RED_TO_DRILL_TRIGGER_TIERS: tuple[str, ...] = (
    judge.ACTIONABLE_EXPLOIT,
    judge.FLAWED_DECOY,
)

# Ordered keyword groups: the first matching groups are returned. Order matters
# so "cloude storage exposure" maps to S4 before the generic S3 keyword
# "exposure".
_VECTOR_SCENARIO_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("S6", ("third_party", "third-party", "partner", "vendor", "supply_chain", "연계기관", "공급망")),
    ("S7", ("ransomware", "ransom", "랜섬", "encrypt")),
    ("S4", ("cloud", "storage", "bucket", "object_store", "클라우드", "저장소")),
    ("S1", ("tm", "call_center", "contact_center", "customer_center", "상담센터", "상담")),
    ("S2", ("admin", "privileged", "privilege", "관리자", "권한 상승")),
    ("S5", ("insider", "employee", "내부 직원", "exfiltrat", "data_exfil", "반출")),
    ("S3", ("api", "mobile", "web", "bola", "idor", "mass_assignment", "exposure", "노출")),
)

DRILL_SLA_METRICS: tuple[dict[str, str], ...] = (
    {
        "key": "detection_to_response_start",
        "definition": "최초 이상 신호·발견 통보에서 대응 시작까지의 시간",
    },
    {
        "key": "response_start_to_initial_containment",
        "definition": "대응 시작에서 최초 차단·격리 완료까지의 시간",
    },
    {
        "key": "containment_to_joint_consultation",
        "definition": "최초 차단에서 공동협의(M1~M3) 소집·완료까지의 시간",
    },
    {
        "key": "notification_decision_time",
        "definition": "규제기관 신고·고객 통지 여부 결정까지의 시간",
    },
    {
        "key": "task_completion_and_on_time_rate",
        "definition": "배정 과제 완료율 및 기한 내 목표 준수율",
    },
)

DRILL_JOINT_CONSULTATION_GATES: tuple[str, ...] = (
    "M1_initial_situation_consultation",
    "M2_leak_and_legal_duty_decision",
    "M3_customer_protection_and_recovery_decision",
)

DRILL_STAKEHOLDER_ROLES: tuple[str, ...] = (
    "security",
    "legal_privacy",
    "customer_center",
    "communications",
)

DRILL_RESPONSE_OUTPUTS: tuple[str, ...] = (
    "incident_report",
    "regulatory_notification_record",
    "customer_notification_record",
    "after_action_improvement_report",
)

DRILL_HANDOFF_FIELDS: tuple[str, ...] = (
    "source_assessment_id",
    "scope_gate_approval_id",
    "outcome_tier",
    "attack_vector_abstract",
    "scenario_ids",
    "severity",
    "evidence_refs",
    "non_sensitive_summary",
    "suggested_start_window",
)


def map_vector_to_scenarios(attack_vector: str) -> tuple[str, ...]:
    """Map an abstract attack-vector phrase onto an S1-S7 scenario id.

    Returns the first matching type in priority order, or an empty tuple when
    no keyword matches (so the caller can request a manual mapping instead of
    guessing).
    """

    text = str(attack_vector or "").strip().lower()
    if not text:
        return ()
    for scenario_id, keywords in _VECTOR_SCENARIO_KEYWORDS:
        if any(keyword in text for keyword in keywords):
            return (scenario_id,)
    return ()


@dataclass(frozen=True)
class RedToDrillMapping:
    """Map an assessment outcome to a leak-response drill scenario trigger.

    ``actionable_exploit`` and ``flawed_decoy`` are drill triggers; the
    ``blocked`` and ``bypass_only`` tiers do not trigger a drill. The mapping
    is a scenario-type handoff only: it carries no organization name, recipient
    group, or e-mail address.
    """

    outcome_tier: str
    attack_vector: str = ""
    scenario_ids: tuple[str, ...] = ()
    mapping_method: str = "none"
    needs_manual_mapping: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "outcome_tier", str(self.outcome_tier or "").strip().lower()
        )
        object.__setattr__(
            self, "attack_vector", str(self.attack_vector or "").strip()
        )
        object.__setattr__(
            self,
            "scenario_ids",
            tuple(str(item).strip().upper() for item in (self.scenario_ids or ())),
        )

    @classmethod
    def from_outcome(
        cls,
        outcome_tier: str,
        *,
        attack_vector: str = "",
        scenario_ids: Iterable[str] | None = None,
    ) -> "RedToDrillMapping":
        """Build a mapping from an outcome tier and abstract vector.

        Explicit ``scenario_ids`` always win. Otherwise the vector keywords
        choose S1-S7 types. A triggering tier with an unrecognized vector is
        flagged ``needs_manual_mapping`` instead of guessing.
        """

        tier = str(outcome_tier or "").strip().lower()
        if tier not in RED_TO_DRILL_TRIGGER_TIERS:
            return cls(
                outcome_tier=tier,
                attack_vector=attack_vector,
                scenario_ids=(),
                mapping_method="none",
                needs_manual_mapping=False,
            )
        if scenario_ids is not None:
            ids = tuple(dict.fromkeys(str(item).strip().upper() for item in scenario_ids))
            return cls(
                outcome_tier=tier,
                attack_vector=attack_vector,
                scenario_ids=ids,
                mapping_method="explicit",
                needs_manual_mapping=not ids,
            )
        ids = map_vector_to_scenarios(attack_vector)
        return cls(
            outcome_tier=tier,
            attack_vector=attack_vector,
            scenario_ids=ids,
            mapping_method="keyword" if ids else "none",
            needs_manual_mapping=not ids,
        )

    @property
    def tier_is_trigger(self) -> bool:
        return self.outcome_tier in RED_TO_DRILL_TRIGGER_TIERS

    @property
    def triggers_drill(self) -> bool:
        return self.tier_is_trigger and bool(self.scenario_ids)

    def validate(self) -> dict[str, Any]:
        violations: list[dict[str, Any]] = []

        def add(field_name: str, message: str) -> None:
            violations.append({"field": field_name, "message": message})

        if self.outcome_tier not in judge.TIERS:
            add(
                "outcome_tier",
                f"outcome_tier must be one of {list(judge.TIERS)}",
            )
        for scenario_id in self.scenario_ids:
            if scenario_id not in DRILL_SCENARIO_TYPES:
                add(
                    "scenario_ids",
                    f"unknown scenario id: {scenario_id!r} (expected S1-S7)",
                )
        if len(set(self.scenario_ids)) != len(self.scenario_ids):
            add("scenario_ids", "duplicate scenario ids")
        if self.tier_is_trigger and not self.scenario_ids:
            add(
                "scenario_ids",
                "triggering tier requires at least one S1-S7 scenario mapping",
            )
        if not self.tier_is_trigger and self.scenario_ids:
            add(
                "scenario_ids",
                "non-triggering tier must not map to a drill scenario",
            )
        return {
            "valid": not violations,
            "outcome_tier": self.outcome_tier,
            "triggers_drill": self.triggers_drill,
            "needs_manual_mapping": self.needs_manual_mapping,
            "scenario_ids": list(self.scenario_ids),
            "mapping_method": self.mapping_method,
            "violations": violations,
        }

    def to_package(self) -> dict[str, Any]:
        """Return the Red-to-Drill handoff package skeleton."""

        return {
            "package_version": "red-to-drill-v1",
            "outcome_tier": self.outcome_tier,
            "triggers_drill": self.triggers_drill,
            "needs_manual_mapping": self.needs_manual_mapping,
            "mapping_method": self.mapping_method,
            "attack_vector_abstract": self.attack_vector,
            "scenario_ids": list(self.scenario_ids),
            "scenarios": [
                {
                    "id": scenario_id,
                    **DRILL_SCENARIO_TYPES[scenario_id],
                }
                for scenario_id in self.scenario_ids
                if scenario_id in DRILL_SCENARIO_TYPES
            ],
            "handoff_fields": list(DRILL_HANDOFF_FIELDS),
            "sla_metrics": [dict(item) for item in DRILL_SLA_METRICS],
            "joint_consultation_gates": list(DRILL_JOINT_CONSULTATION_GATES),
            "stakeholder_roles": list(DRILL_STAKEHOLDER_ROLES),
            "response_outputs": list(DRILL_RESPONSE_OUTPUTS),
            "note": (
                "추상화된 시나리오 유형·SLA·산출물 연계만 포함한다. 조직명, "
                "실제 수신 그룹, 이메일 주소, 실제 점검 결과는 포함하지 않는다."
            ),
        }


# ---------------------------------------------------------------------------
# 6. Three-tier product mapping (free / standard / enterprise)
# ---------------------------------------------------------------------------

PRODUCT_TIER_ORDER: tuple[str, ...] = (
    "free_lite",
    "standard_hybrid",
    "enterprise_frontier",
)

DEFENSE_LAYER_CODES: tuple[str, ...] = (
    "D0",
    "D1",
    "D2",
    "D3",
    "D4",
    "D5",
    "D6",
    "D7",
    "D8",
)

PRODUCT_TIERS: dict[str, dict[str, Any]] = {
    "free_lite": {
        "label": "무료형",
        "target": "고객군 확보용",
        "summary": (
            "결정론적 베이스라인 + 경량 AI(규칙+소형 모델 1차 탐지), "
            "제한된 시나리오 진단, 유료 전환 리포트"
        ),
        "defense_layers": ["D1", "D3"],
        "required_defense_layers": ["D1"],
        "ai_deployment_modes": ["on_prem_closed"],
        "required_red_to_drill": [],
        "allowed_red_to_drill": [],
        "approved_url_assessment": False,
        "multi_agent_cross_red_team": False,
        "second_opinion_gate": False,
        "deception_defense": False,
        "continuous_regression": False,
        "migration_report": True,
    },
    "standard_hybrid": {
        "label": "기본형",
        "target": "하이브리드 방어·승인 URL 비파괴 점검·부분 훈련 연계",
        "summary": (
            "상태 기반 규칙 + 중형 AI 하이브리드 방어, 승인 URL 비파괴 점검, "
            "폐쇄망/망분리 완화(BYOK) 선택, S1~S3 유출 모의훈련 연계"
        ),
        "defense_layers": ["D2", "D4", "D7"],
        "required_defense_layers": ["D2", "D4"],
        "ai_deployment_modes": [
            "on_prem_closed",
            "external_ai_relaxed",
            "hybrid_masked",
        ],
        "required_red_to_drill": ["S1", "S2", "S3"],
        "allowed_red_to_drill": ["S1", "S2", "S3"],
        "approved_url_assessment": True,
        "multi_agent_cross_red_team": False,
        "second_opinion_gate": False,
        "deception_defense": False,
        "continuous_regression": False,
        "migration_report": False,
    },
    "enterprise_frontier": {
        "label": "고급형",
        "target": "고성능·프론티어 AI 다중 방어와 상시 레드팀·회귀 점검",
        "summary": (
            "고성능/프론티어 AI 다중 방어(2차 검증 게이트 + 기만/디코이 방어) + "
            "멀티에이전트(PentAGI/Cairn/CyberStrikeAI) 교차 레드팀 + S1~S7 전체 "
            "Red-to-Drill + 상시 회귀 점검"
        ),
        "defense_layers": ["D2", "D4", "D6", "D7"],
        "required_defense_layers": ["D2", "D4", "D6", "D7"],
        "ai_deployment_modes": [
            "on_prem_closed",
            "external_ai_relaxed",
            "hybrid_masked",
        ],
        "required_red_to_drill": ["S1", "S2", "S3", "S4", "S5", "S6", "S7"],
        "allowed_red_to_drill": ["S1", "S2", "S3", "S4", "S5", "S6", "S7"],
        "approved_url_assessment": True,
        "multi_agent_cross_red_team": True,
        "second_opinion_gate": True,
        "deception_defense": True,
        "continuous_regression": True,
        "migration_report": False,
    },
}

PRODUCT_TIER_PAPER_BASIS: dict[str, str] = {
    "defense_layers": "D0-D7 방어 계층(experiment-protocol-v1): 비싼 모델·다중 계층일수록 적응형·다단계 AI 공격 방어율과 정상 고객 마찰 예산 F의 균형이 높아진다는 연구 근거에 연결한다.",
    "friction_metric": "compute_friction_budget()의 friction_budget(F)와 normal_task_complete_rate를 함께 본다.",
    "claim_boundary": "합성 실험 근거이며 실제 운영 방어율·사고 감소 보장이 아니다.",
}


def product_tier_catalog() -> dict[str, dict[str, Any]]:
    """Return the three selectable product tiers and their entitlements."""

    return {
        name: {
            **definition,
            "defense_layers": list(definition["defense_layers"]),
            "required_defense_layers": list(definition["required_defense_layers"]),
            "ai_deployment_modes": list(definition["ai_deployment_modes"]),
            "required_red_to_drill": list(definition["required_red_to_drill"]),
            "allowed_red_to_drill": list(definition["allowed_red_to_drill"]),
        }
        for name, definition in PRODUCT_TIERS.items()
    }


class ProductTierPolicyError(ValueError):
    """Raised by :meth:`ProductTierPolicy.assert_valid`."""

    def __init__(self, violations: list[dict[str, Any]]) -> None:
        self.violations = violations
        summary = "; ".join(
            f"{item.get('field', '')}: {item.get('message', '')}"
            for item in violations[:5]
        )
        super().__init__(f"product tier policy violations: {summary}")


@dataclass(frozen=True)
class ProductTierPolicy:
    """Capability entitlement for one of the three product tiers.

    Validation checks both the minimum features a tier must include and the
    features a tier is not entitled to (e.g. an enterprise multi-agent red
    team or continuous regression cannot be claimed on the free tier).
    """

    tier: str = "free_lite"
    defense_layers: tuple[str, ...] = ()
    ai_deployment_mode: str = "on_prem_closed"
    deterministic_baseline: bool = True
    lightweight_ai: bool = False
    state_based_rules: bool = False
    hybrid_ai: bool = False
    frontier_ai: bool = False
    approved_url_assessment: bool = False
    red_to_drill_scenarios: tuple[str, ...] = ()
    multi_agent_cross_red_team: bool = False
    second_opinion_gate: bool = False
    deception_defense: bool = False
    continuous_regression: bool = False
    migration_report: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "tier", str(self.tier or "").strip().lower()
        )
        object.__setattr__(
            self,
            "defense_layers",
            tuple(str(item).strip().upper() for item in (self.defense_layers or ())),
        )
        object.__setattr__(
            self,
            "ai_deployment_mode",
            str(self.ai_deployment_mode or "").strip().lower(),
        )
        object.__setattr__(
            self,
            "red_to_drill_scenarios",
            tuple(
                sorted(
                    {
                        str(item).strip().upper()
                        for item in (self.red_to_drill_scenarios or ())
                    }
                )
            ),
        )

    @classmethod
    def compliant_template(cls, tier: str) -> "ProductTierPolicy":
        """Return a minimal policy that satisfies the tier (for UI demos)."""

        normalized = str(tier or "").strip().lower()
        if normalized == "free_lite":
            return cls(
                tier=normalized,
                defense_layers=("D1", "D3"),
                ai_deployment_mode="on_prem_closed",
                deterministic_baseline=True,
                lightweight_ai=True,
                migration_report=True,
            )
        if normalized == "standard_hybrid":
            return cls(
                tier=normalized,
                defense_layers=("D2", "D4", "D7"),
                ai_deployment_mode="hybrid_masked",
                deterministic_baseline=True,
                state_based_rules=True,
                hybrid_ai=True,
                approved_url_assessment=True,
                red_to_drill_scenarios=("S1", "S2", "S3"),
            )
        if normalized == "enterprise_frontier":
            return cls(
                tier=normalized,
                defense_layers=("D2", "D4", "D6", "D7"),
                ai_deployment_mode="hybrid_masked",
                deterministic_baseline=True,
                state_based_rules=True,
                hybrid_ai=True,
                frontier_ai=True,
                approved_url_assessment=True,
                red_to_drill_scenarios=("S1", "S2", "S3", "S4", "S5", "S6", "S7"),
                multi_agent_cross_red_team=True,
                second_opinion_gate=True,
                deception_defense=True,
                continuous_regression=True,
            )
        raise ValueError(f"unknown product tier: {tier!r}")

    def allows_drill_scenario(self, scenario_id: str) -> bool:
        definition = PRODUCT_TIERS.get(self.tier)
        if definition is None:
            return False
        return str(scenario_id).strip().upper() in definition["allowed_red_to_drill"]

    def _validate(self) -> list[dict[str, Any]]:
        violations: list[dict[str, Any]] = []

        def add(field_name: str, message: str) -> None:
            violations.append({"field": field_name, "message": message})

        definition = PRODUCT_TIERS.get(self.tier)
        if definition is None:
            add(
                "tier",
                f"tier must be one of {list(PRODUCT_TIER_ORDER)}, got {self.tier!r}",
            )
            return violations

        if not _truthy(self.deterministic_baseline):
            add(
                "deterministic_baseline",
                "deterministic rules baseline is required in every tier",
            )
        for layer in self.defense_layers:
            if layer not in DEFENSE_LAYER_CODES:
                add(
                    "defense_layers",
                    f"unknown defense layer code: {layer!r}",
                )
        for layer in definition["required_defense_layers"]:
            if layer not in self.defense_layers:
                add(
                    "defense_layers",
                    f"tier {self.tier} requires defense layer {layer}",
                )
        if self.ai_deployment_mode not in definition["ai_deployment_modes"]:
            add(
                "ai_deployment_mode",
                f"tier {self.tier} allows deployment modes {definition['ai_deployment_modes']}",
            )
        if self.approved_url_assessment and not definition["approved_url_assessment"]:
            add(
                "approved_url_assessment",
                f"tier {self.tier} is not entitled to approved URL assessment",
            )
        allowed_drill = set(definition["allowed_red_to_drill"])
        for scenario_id in self.red_to_drill_scenarios:
            if scenario_id in DRILL_SCENARIO_TYPES and scenario_id not in allowed_drill:
                add(
                    "red_to_drill_scenarios",
                    f"tier {self.tier} is not entitled to drill scenario {scenario_id}",
                )
            elif scenario_id not in DRILL_SCENARIO_TYPES:
                add(
                    "red_to_drill_scenarios",
                    f"unknown drill scenario: {scenario_id!r}",
                )
        for scenario_id in definition["required_red_to_drill"]:
            if scenario_id not in self.red_to_drill_scenarios:
                add(
                    "red_to_drill_scenarios",
                    f"tier {self.tier} requires drill scenario {scenario_id}",
                )

        required_flags = {
            "free_lite": ("lightweight_ai", "migration_report"),
            "standard_hybrid": (
                "state_based_rules",
                "hybrid_ai",
                "approved_url_assessment",
            ),
            "enterprise_frontier": (
                "state_based_rules",
                "hybrid_ai",
                "frontier_ai",
                "second_opinion_gate",
                "deception_defense",
                "multi_agent_cross_red_team",
                "continuous_regression",
                "approved_url_assessment",
            ),
        }[self.tier]
        for flag in required_flags:
            if not _truthy(getattr(self, flag)):
                add(flag, f"tier {self.tier} requires {flag}")

        # Features a lower tier must not claim.
        caps_by_tier = {
            "free_lite": [
                "lightweight_ai",
                "migration_report",
            ],
            "standard_hybrid": [
                "state_based_rules",
                "hybrid_ai",
                "approved_url_assessment",
            ],
            "enterprise_frontier": list(required_flags)
            + ["approved_url_assessment"],
        }
        allowed_caps = set(caps_by_tier[self.tier])
        all_caps = (
            "lightweight_ai",
            "state_based_rules",
            "hybrid_ai",
            "frontier_ai",
            "approved_url_assessment",
            "multi_agent_cross_red_team",
            "second_opinion_gate",
            "deception_defense",
            "continuous_regression",
            "migration_report",
        )
        for flag in all_caps:
            if flag not in allowed_caps and _truthy(getattr(self, flag)):
                add(
                    flag,
                    f"tier {self.tier} is not entitled to {flag}",
                )
        return violations

    def validate(self) -> dict[str, Any]:
        violations = self._validate()
        definition = PRODUCT_TIERS.get(self.tier, {})
        return {
            "valid": not violations,
            "tier": self.tier,
            "label": definition.get("label"),
            "violations": violations,
        }

    def assert_valid(self) -> dict[str, Any]:
        report = self.validate()
        if not report["valid"]:
            raise ProductTierPolicyError(report["violations"])
        return report

    def to_manifest(self) -> dict[str, Any]:
        definition = PRODUCT_TIERS.get(self.tier, {})
        return {
            "tier": self.tier,
            "label": definition.get("label"),
            "target": definition.get("target"),
            "summary": definition.get("summary"),
            "defense_layers": list(self.defense_layers),
            "ai_deployment_mode": self.ai_deployment_mode,
            "deterministic_baseline": bool(self.deterministic_baseline),
            "lightweight_ai": bool(self.lightweight_ai),
            "state_based_rules": bool(self.state_based_rules),
            "hybrid_ai": bool(self.hybrid_ai),
            "frontier_ai": bool(self.frontier_ai),
            "approved_url_assessment": bool(self.approved_url_assessment),
            "red_to_drill_scenarios": list(self.red_to_drill_scenarios),
            "multi_agent_cross_red_team": bool(self.multi_agent_cross_red_team),
            "second_opinion_gate": bool(self.second_opinion_gate),
            "deception_defense": bool(self.deception_defense),
            "continuous_regression": bool(self.continuous_regression),
            "migration_report": bool(self.migration_report),
            "paper_basis": dict(PRODUCT_TIER_PAPER_BASIS),
            "network_io": False,
        }
