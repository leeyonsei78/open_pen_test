from __future__ import annotations

import json
from argparse import Namespace
from pathlib import Path

import pandas as pd

from finsec.data import generate_dataset
from finsec.experiment import run_experiment
from finsec.metrics import calculate_metrics


def test_dataset_is_deterministic_and_synthetic() -> None:
    first = generate_dataset(n_users=8, normal_per_user=8, anomaly_count=16, seed=7)
    second = generate_dataset(n_users=8, normal_per_user=8, anomaly_count=16, seed=7)
    pd.testing.assert_frame_equal(first.events, second.events)
    assert first.events["user_id"].str.startswith("U").all()
    assert first.events["account_id"].str.startswith("A").all()
    assert first.events["label"].isin([0, 1]).all()


def test_metrics_use_expected_confusion_matrix() -> None:
    result = calculate_metrics(
        [0, 0, 1, 1],
        [0, 1, 1, 0],
        detection_time_ms=10,
        analysis_time_ms=2,
        n_events=4,
    )
    assert result["tp"] == 1
    assert result["tn"] == 1
    assert result["fp"] == 1
    assert result["fn"] == 1
    assert result["false_positive_rate"] == 0.5


def test_experiment_writes_reproducible_artifacts(tmp_path: Path) -> None:
    output = tmp_path / "results"
    args = Namespace(
        output=output,
        seed=3,
        users=8,
        normal_per_user=8,
        anomalies=16,
        assistant_mode="template",
        ollama_model="llama3.1:8b",
        max_ollama_alerts=1,
    )
    run_experiment(args)
    assert (output / "summary.csv").exists()
    assert (output / "summary.json").exists()
    assert (output / "dashboard.html").exists()
    summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    assert len(summary["models"]) == 4
    assert set(pd.read_csv(output / "summary.csv")["model"]) == {
        "rules",
        "machine_learning",
        "rules_plus_machine_learning",
        "rules_ml_with_ai_assistant",
    }
