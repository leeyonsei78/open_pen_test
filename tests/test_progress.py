from __future__ import annotations

import json
from types import SimpleNamespace

from finsec.mock_lab.runner import ProgressReporter


def test_progress_reporter_flushes_campaign_seed_and_completion_events(tmp_path) -> None:
    path = tmp_path / "progress.jsonl"
    reporter = ProgressReporter(path, total_seeds=1, interval=1)
    reporter.set_plan(campaigns_per_seed=1)
    reporter.campaign_completed(
        seed=1,
        campaign_id="cmp-test",
        case_id="S1",
        attack_mode="fixed",
        outcome=SimpleNamespace(error=None, fallback_count=0),
        llm_stats={
            "defender_calls": 1,
            "defender_timeouts": 0,
            "defender_fallbacks": 0,
        },
    )
    reporter.seed_completed(seed=1, campaign_count=1, campaign_errors=0)
    reporter.completed(campaign_errors=0)
    reporter.close()

    rows = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
    ]
    assert [row["event"] for row in rows] == [
        "started",
        "plan",
        "campaign_completed",
        "seed_completed",
        "completed",
    ]
    assert rows[2]["completed_campaigns"] == 1
    assert rows[2]["llm"]["defender_calls"] == 1
    assert rows[-1]["completed_seeds"] == 1
