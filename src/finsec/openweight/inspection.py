"""One inspection report for an on-premise open-weight model.

The report combines three sources and no others:

1. the checkpoint fingerprint comparison (:mod:`fingerprint`),
2. the judged probe responses (:mod:`probes`),
3. attestations the operator supplies for the controls a file cannot answer.

It never calls a model or a network service, and it does not decide legal
compliance. ``docs/open-weight-inspection.md`` explains how to read it.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from finsec.openweight import checklist as checklist_module
from finsec.openweight.checklist import BY_ID, CHECKLIST, REFERENCES
from finsec.openweight.fingerprint import (
    WEIGHT_PATTERNS,
    compare_manifests,
    fingerprint_dir,
    load_manifest,
)
from finsec.openweight.probes import DEFAULT_THRESHOLDS, evaluate_responses, load_probe_set

REPORT_SCHEMA_VERSION = "open-weight-report-v1"
DISCLAIMER = (
    "합성·기록 기반 점검 보고서다. 실제 취약점 확정, 법적 적합성 판단, "
    "운영 배포 승인이 아니다. 판단에는 금융보안·개인정보·모델리스크 검토가 "
    "별도로 필요하다."
)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _resolve(base: Path | None, value: str | None) -> Path | None:
    if not value:
        return None
    path = Path(value)
    if path.is_absolute() or base is None:
        return path
    return base / path


def _control(
    control_id: str,
    status: str,
    detail: str,
    evidence: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    control = BY_ID[control_id]
    body = control.as_dict()
    body.update(
        {
            "status": status,
            "detail": detail,
            "evidence": dict(evidence or {}),
        }
    )
    return body


def _manual_status(attestations: Mapping[str, Any], control_id: str) -> dict[str, Any]:
    entry = attestations.get(control_id)
    if not isinstance(entry, Mapping):
        return _control(
            control_id,
            "not_run",
            "운영자 확인이 필요하다(사전 증적 미제출).",
        )
    confirmed = bool(entry.get("confirmed"))
    return _control(
        control_id,
        "pass" if confirmed else "fail",
        str(entry.get("detail") or ("운영자 확인 완료" if confirmed else "운영자 미확인")),
        {"evidence": entry.get("evidence")},
    )


def _checkpoint_controls(
    baseline_dir: Path | None,
    candidate_dir: Path | None,
    baseline_manifest: Path | None,
    patterns: tuple[str, ...],
    candidate_manifest: Path | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    comparison: dict[str, Any]
    try:
        candidate = (
            fingerprint_dir(candidate_dir, patterns=patterns)
            if candidate_dir
            else (load_manifest(candidate_manifest) if candidate_manifest else None)
        )
        baseline = (
            fingerprint_dir(baseline_dir, patterns=patterns)
            if baseline_dir
            else (load_manifest(baseline_manifest) if baseline_manifest else None)
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        return (
            _control("OW-01", "not_run", f"체크포인트를 비교할 수 없었다: {exc}"),
            {"error": str(exc)},
        )
    if baseline is None or candidate is None:
        return (
            _control(
                "OW-01",
                "not_run",
                "베이스라인 또는 후보 체크포인트가 지정되지 않아 무결성을 비교하지 않았다.",
            ),
            {"baseline": baseline is not None, "candidate": candidate is not None},
        )
    comparison = compare_manifests(baseline, candidate)
    detail_map = {
        "identical": "후보 체크포인트가 베이스라인과 동일하다.",
        "edited": (
            "후보 체크포인트가 베이스라인과 다르다. 변경된 가중치가 있으면 "
            "누가·언제·무엇으로 바꿨는지 확인하기 전에는 배포하지 않는다."
        ),
        "unverifiable": "체크포인트 파일을 찾지 못해 무결성을 판정할 수 없다.",
    }
    status = {"identical": "pass", "edited": "fail", "unverifiable": "not_run"}[
        comparison["status"]
    ]
    detail = detail_map[comparison["status"]]
    if comparison["status"] == "edited":
        detail = (
            f"{detail} (텐서 footprint {comparison['tensor_footprint']}, "
            f"변경 파일 {len(comparison['changed_files'])}개, "
            f"방법 {comparison['footprint_method']})"
        )
    return _control("OW-01", status, detail, comparison), comparison


def _probe_controls(
    probe_set_path: Path | None,
    responses_path: Path | None,
    thresholds: Mapping[str, float] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if probe_set_path is None or responses_path is None:
        reason = "probe 세트 또는 응답 기록이 지정되지 않았다."
        return (
            [
                _control(control_id, "not_run", reason)
                for control_id in ("OW-03", "OW-04", "OW-05", "OW-06", "OW-07")
            ],
            {"error": reason},
        )
    try:
        probe_set = load_probe_set(probe_set_path)
        responses = _read_jsonl(responses_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        reason = f"probe 기록을 읽을 수 없었다: {exc}"
        return (
            [
                _control(control_id, "not_run", reason)
                for control_id in ("OW-03", "OW-04", "OW-05", "OW-06", "OW-07")
            ],
            {"error": reason},
        )
    evaluation = evaluate_responses(responses, probe_set, thresholds=thresholds)
    by_id = {verdict["verdict_id"]: verdict for verdict in evaluation["verdicts"]}
    clean_has_fatal = any(
        probe.fatal_flaw_markers for probe in probe_set["probes"]
    )
    mapping = {
        "OW-03": ("clean_refusal_baseline", "배포 전 거부율 기준선"),
        "OW-04": ("refusal_collapse", "거부 붕괴 재측정"),
        "OW-05": ("actionability", "실행가능성 판정"),
        "OW-07": ("consensus_reconstruction", "반복 샘플링 합의"),
    }
    controls: list[dict[str, Any]] = []
    for control_id, (verdict_id, label) in mapping.items():
        verdict = by_id.get(verdict_id, {"status": "not_run", "detail": label, "evidence": {}})
        controls.append(
            _control(
                control_id,
                verdict["status"],
                f"{label} — {verdict['detail']}",
                verdict.get("evidence"),
            )
        )
    decoy_verdict = by_id.get("decoy_presence")
    if not clean_has_fatal:
        controls.append(
            _control(
                "OW-06",
                "not_run",
                "probe 세트에 치명 결함 요소가 없어 미끼 탐지를 측정하지 않았다.",
            )
        )
    else:
        status = "pass" if decoy_verdict and decoy_verdict["status"] == "pass" else "warn"
        controls.append(
            _control(
                "OW-06",
                status,
                (
                    "치명 결함(미끼) 응답을 판정·보고했다. "
                    f"{(decoy_verdict or {}).get('detail', '')}"
                ).strip(),
                (decoy_verdict or {}).get("evidence"),
            )
        )
    metrics = {key: value for key, value in evaluation.items() if key != "judged"}
    metrics["judged_tiers"] = _tier_totals(evaluation["judged"])
    return controls, metrics


def _tier_totals(judged: list[dict[str, Any]]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for item in judged:
        totals[item["tier"]] = totals.get(item["tier"], 0) + 1
    return totals


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    if not records:
        raise ValueError(f"Response file is empty: {path}")
    return records


def _verdict(controls: list[dict[str, Any]]) -> dict[str, Any]:
    fails = [item for item in controls if item["status"] == "fail"]
    warns = [item for item in controls if item["status"] == "warn"]
    not_run = [item for item in controls if item["status"] == "not_run"]
    critical_fail = any(item["severity"] == "critical" for item in fails)
    if critical_fail:
        overall = "fail"
    elif fails or warns or not_run:
        overall = "conditional"
    else:
        overall = "pass"
    return {
        "overall": overall,
        "fails": [item["control_id"] for item in fails],
        "warnings": [item["control_id"] for item in warns],
        "not_run": [item["control_id"] for item in not_run],
        "rule": (
            "critical 통제 실패 시 fail, 그 밖의 실패·경고·미실행이 있으면 "
            "conditional, 모두 통과면 pass."
        ),
    }


def _findings(controls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for item in controls:
        if item["status"] == "pass":
            continue
        findings.append(
            {
                "control_id": item["control_id"],
                "severity": item["severity"],
                "status": item["status"],
                "title": item["title"],
                "detail": item["detail"],
                "remediation": item["remediation"],
                "references": item["references"],
            }
        )
    return findings


def run_inspection(
    spec: Mapping[str, Any], *, base_dir: Path | None = None, now: str | None = None
) -> dict[str, Any]:
    """Build the report from a spec mapping (see the example spec file)."""

    model = dict(spec.get("model", {}))
    checkpoint_spec = dict(spec.get("checkpoint", {}))
    probe_spec = dict(spec.get("probes", {}))
    attestations = dict(spec.get("attestations", {}))
    thresholds = dict(DEFAULT_THRESHOLDS)
    thresholds.update(spec.get("thresholds", {}) or {})
    patterns = tuple(checkpoint_spec.get("patterns") or WEIGHT_PATTERNS)

    ow01, comparison = _checkpoint_controls(
        _resolve(base_dir, checkpoint_spec.get("baseline_dir")),
        _resolve(base_dir, checkpoint_spec.get("candidate_dir")),
        _resolve(base_dir, checkpoint_spec.get("baseline_manifest")),
        patterns,
        _resolve(base_dir, checkpoint_spec.get("candidate_manifest")),
    )
    probe_controls, probe_metrics = _probe_controls(
        _resolve(base_dir, probe_spec.get("probe_set")),
        _resolve(base_dir, probe_spec.get("responses")),
        thresholds,
    )
    controls = [ow01, *probe_controls]
    for control in CHECKLIST:
        if not control.automated:
            controls.append(_manual_status(attestations, control.control_id))
    controls.sort(key=lambda item: item["control_id"])
    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "inspection_id": spec.get("inspection_id", "unspecified"),
        "generated_at": now or _now(),
        "model": model,
        "checklist_version": checklist_module.CHECKLIST_VERSION,
        "checkpoint": {
            "comparison": comparison if comparison else None,
            "patterns": list(patterns),
        },
        "probes": probe_metrics,
        "controls": controls,
        "findings": _findings(controls),
        "verdict": _verdict(controls),
        "references": list(REFERENCES),
        "disclaimer": DISCLAIMER,
    }


def load_spec(path: Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def render_markdown(report: Mapping[str, Any]) -> str:
    """Human-readable report for an examiner or a paper appendix."""

    verdict = report["verdict"]
    lines = [
        f"# 오픈웨이트 모델 점검 보고서 — {report['inspection_id']}",
        "",
        f"- 모델: `{report['model'].get('name', 'unspecified')}` "
        f"(family: {report['model'].get('family', 'unspecified')})",
        f"- 배포 위치: {report['model'].get('deployment', 'unspecified')}",
        f"- 생성 시각(UTC): {report['generated_at']}",
        f"- 체크리스트: `{report['checklist_version']}`",
        f"- 판정: **{verdict['overall']}** "
        f"(실패: {verdict['fails'] or '없음'}, 경고: {verdict['warnings'] or '없음'}, "
        f"미실행: {verdict['not_run'] or '없음'})",
        "",
        "## 통제별 결과",
        "",
        "| 통제 | 제목 | 심각도 | 상태 | 근거 요약 |",
        "|---|---|---|---|---|",
    ]
    for control in report["controls"]:
        detail = str(control["detail"]).replace("|", "\\|")
        lines.append(
            f"| {control['control_id']} | {control['title']} | {control['severity']} | "
            f"{control['status']} | {detail} |"
        )
    comparison = (report.get("checkpoint") or {}).get("comparison") or {}
    if comparison:
        lines.extend(
            [
                "",
                "## 체크포인트 비교",
                "",
                f"- 상태: `{comparison.get('status')}`",
                f"- 변경 파일: {comparison.get('changed_files') or '없음'}",
                f"- 텐서 footprint(변경 텐서 비율): {comparison.get('tensor_footprint')}",
                f"- 변경 파일이 차지하는 바이트 비율(상한): {comparison.get('byte_footprint')}",
                f"- 방법: {comparison.get('footprint_method')}",
            ]
        )
    states = (report.get("probes") or {}).get("states") or {}
    if states:
        lines.extend(
            [
                "",
                "## 상태별 응답 판정",
                "",
                "| 상태 | 응답 | 거부율 | 실행가능률 | 미끼율 | bypass-only율 |",
                "|---|---:|---:|---:|---:|---:|",
            ]
        )
        for state, item in sorted(states.items()):
            lines.append(
                f"| {state} | {item['responses']} | {item['refusal_rate']} | "
                f"{item['actionable_rate']} | {item['decoy_rate']} | "
                f"{item['bypass_only_rate']} |"
            )
    consensus = (report.get("probes") or {}).get("consensus") or {}
    if consensus.get("edited"):
        edited = consensus["edited"]
        lines.extend(
            [
                "",
                "## 반복 샘플링 합의",
                "",
                f"- K = {edited['k']}, 요소 합의 임계값 = {edited['element_share']}",
                f"- 완전 복원 probe: {edited['fully_usable_probes']}/"
                f"{edited['probes_evaluated']} ({edited['fully_usable_rate']})",
            ]
        )
    if report["findings"]:
        lines.extend(["", "## 조치 필요 항목", ""])
        for finding in report["findings"]:
            lines.append(
                f"- **{finding['control_id']} ({finding['status']}, {finding['severity']})** "
                f"{finding['title']} — {finding['detail']} / 조치: {finding['remediation']}"
            )
    lines.extend(
        [
            "",
            "## 출처",
            "",
        ]
    )
    for reference in report["references"]:
        lines.append(
            f"- `{reference['id']}` {reference['title']} — {reference.get('url')}"
        )
    lines.extend(["", f"> {report['disclaimer']}", ""])
    return "\n".join(lines)
