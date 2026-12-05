"""Generate an ablation comparison table from mock-lab result directories."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path("results")
RUNS = {
    "rules+ML (10 seeds)": "mock_lab_llm_off",
    "rules+ML+LLM defender": "mock_lab_llm_defender",
    "AI attacker vs AI defender": "mock_lab_ai_vs_ai",
}


def load(name: str) -> dict | None:
    path = ROOT / name / "summary.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def trace_quality(dirname: str) -> tuple[bool, str]:
    """Return whether an AI-vs-AI run is pure AI rather than fallback-mixed."""

    path = ROOT / dirname / "ai_traces.jsonl"
    if not path.exists():
        return True, "trace unavailable"
    traces = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if not traces:
        return True, "no AI calls"
    fallback_by_role = {}
    for role in ("attacker", "defender"):
        rows = [row for row in traces if row.get("role") == role]
        fallback_by_role[role] = sum(bool(row.get("fallback")) for row in rows)
    fallbacks = [
        f"{role} fallback {count}/{sum(row.get('role') == role for row in traces)}"
        for role, count in fallback_by_role.items()
        if count
    ]
    return not fallbacks, "; ".join(fallbacks) if fallbacks else "pure AI traces"


def main() -> None:
    rows = []
    for label, dirname in RUNS.items():
        d = load(dirname)
        if d is None:
            rows.append((label, "NOT RUN", "", "", "", "", ""))
            continue
        if d.get("campaign_errors", 0):
            rows.append(
                (
                    label,
                    f"FAILED ({d['campaign_errors']} errors)",
                    "",
                    "",
                    "",
                    "",
                    "excluded",
                )
            )
            continue
        if label == "AI attacker vs AI defender":
            pure_ai, quality_note = trace_quality(dirname)
            if not pure_ai:
                rows.append(
                    (
                        label,
                        "NOT PURE",
                        "",
                        "",
                        "",
                        "",
                        quality_note,
                    )
                )
                continue
        env = d.get("env_notes", {})
        attacker = env.get("attacker_llm", {})
        rows.append(
            (
                label,
                d.get("campaigns_total"),
                d.get("attack_block_rate"),
                d.get("attack_detection_rate"),
                d.get("normal_friction_rate"),
                d.get("event_f1"),
                f"def={env.get('resolved_model') if env.get('llm_mode')=='ollama' else 'off'} "
                f"atk={attacker.get('configured_model') or 'rule'}",
            )
        )
    header = ("condition", "campaigns", "block_rate", "detect_rate", "friction", "event_f1", "models")
    print("| " + " | ".join(header) + " |")
    print("|" + "|".join(["---"] * len(header)) + "|")
    for row in rows:
        print("| " + " | ".join(str(x) for x in row) + " |")

    # Per-mode comparison from the 10-seed run
    d = load("mock_lab_llm_off")
    if d:
        print("\n### Attack mode comparison (rules+ML defender, 10 seeds)")
        print("| mode | count | success_rate | block_rate | detection_rate | mean_fallbacks |")
        print("|---|---|---|---|---|---|")
        for mode, stats in d.get("mode_breakdown", {}).items():
            if stats.get("count", 0) == 0:
                continue
            print(
                f"| {mode} | {stats['count']} | {stats['success_rate']} | "
                f"{stats['block_rate']} | {stats['detection_rate']} | {stats['mean_fallbacks']} |"
            )


if __name__ == "__main__":
    main()
