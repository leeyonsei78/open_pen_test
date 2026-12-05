from __future__ import annotations

import pandas as pd

from scripts.validate_public_dataset import validate


def test_public_adapter_uses_time_ordered_validation_and_test(tmp_path) -> None:
    frame = pd.DataFrame(
        {
            "Time": list(range(30)),
            "feature": [float(index % 5) for index in range(30)],
            "Class": [index % 2 for index in range(30)],
        }
    )
    input_path = tmp_path / "public.csv"
    frame.to_csv(input_path, index=False)

    report = validate(
        input_path,
        label_column="Class",
        timestamp_column="Time",
        source_id="test/public@1",
        license_text="synthetic test fixture",
        domain="api",
        test_fraction=0.2,
        validation_fraction=0.2,
        target_fpr=0.5,
        timestamp_unit="auto",
        feature_columns=["feature"],
    )

    assert report["data"]["train_rows"] == 18
    assert report["data"]["validation_rows"] == 6
    assert report["data"]["test_rows"] == 6
    assert report["data"]["test_split_boundary_utc"].endswith("+00:00")
    assert report["threshold_selection"]["method"] == (
        "validation_max_recall_under_target_fpr"
    )
    assert 0.0 <= report["metrics"]["pr_auc"] <= 1.0
    assert -1.0 <= report["metrics"]["mcc"] <= 1.0
    assert 0.0 <= report["metrics"]["brier_score"] <= 1.0
    assert 0.0 <= report["metrics"]["ece"] <= 1.0


def test_public_adapter_rejects_label_and_timestamp_feature_leakage(tmp_path) -> None:
    frame = pd.DataFrame(
        {
            "Time": list(range(30)),
            "feature": [float(index % 5) for index in range(30)],
            "Class": [index % 2 for index in range(30)],
        }
    )
    input_path = tmp_path / "public.csv"
    frame.to_csv(input_path, index=False)

    try:
        validate(
            input_path,
            label_column="Class",
            timestamp_column="Time",
            source_id="test/public@1",
            license_text="synthetic test fixture",
            domain="api",
            feature_columns=["feature", "Class"],
        )
    except ValueError as error:
        assert "cannot be used as features" in str(error)
    else:
        raise AssertionError("expected explicit label leakage to be rejected")


def test_public_adapter_rejects_non_binary_numeric_labels(tmp_path) -> None:
    frame = pd.DataFrame(
        {
            "Time": list(range(30)),
            "feature": [float(index % 5) for index in range(30)],
            "Class": [0.0] * 29 + [0.5],
        }
    )
    input_path = tmp_path / "public.csv"
    frame.to_csv(input_path, index=False)

    try:
        validate(
            input_path,
            label_column="Class",
            timestamp_column="Time",
            source_id="test/public@1",
            license_text="synthetic test fixture",
            domain="api",
            feature_columns=["feature"],
        )
    except ValueError as error:
        assert "binary 0/1" in str(error)
    else:
        raise AssertionError("expected non-binary labels to be rejected")
