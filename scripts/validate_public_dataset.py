"""Offline validation adapter for a legally cleared public auth/API dataset.

The script intentionally has no download or network code. A researcher must
provide a local CSV, source identifier, and the provider's license/research-use
terms. It performs a time-ordered holdout and records a SHA-256 provenance
hash, so the public-data result remains separate from synthetic mock-lab runs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _metrics(y_true: pd.Series, y_pred: Any) -> dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "false_positive_rate": round(float(fp / (fp + tn)) if fp + tn else 0.0, 6),
        "false_negative_rate": round(float(fn / (fn + tp)) if fn + tp else 0.0, 6),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def validate(
    input_path: Path,
    *,
    label_column: str,
    timestamp_column: str,
    source_id: str,
    license_text: str,
    domain: str,
    test_fraction: float,
    feature_columns: list[str] | None,
) -> dict[str, Any]:
    if not source_id.strip() or not license_text.strip():
        raise ValueError("source_id and license_text are mandatory provenance fields")
    if not 0.1 <= test_fraction <= 0.5:
        raise ValueError("test_fraction must be between 0.1 and 0.5")
    frame = pd.read_csv(input_path)
    required = {label_column, timestamp_column}
    missing = sorted(required - set(frame.columns))
    if missing:
        raise ValueError(f"Missing required columns: {missing}")
    labels = pd.to_numeric(frame[label_column], errors="raise").astype(int)
    if not set(labels.unique()).issubset({0, 1}):
        raise ValueError("label column must contain only binary 0/1 values")
    timestamps = pd.to_datetime(frame[timestamp_column], errors="raise", utc=True)
    frame = frame.assign(_label=labels, _timestamp=timestamps).sort_values("_timestamp")
    split_index = max(1, min(len(frame) - 1, int(len(frame) * (1 - test_fraction))))
    train = frame.iloc[:split_index].copy()
    test = frame.iloc[split_index:].copy()
    if train["_label"].nunique() < 2 or test["_label"].nunique() < 2:
        raise ValueError("time split must contain both labels in train and test")

    excluded = {label_column, timestamp_column, "_label", "_timestamp"}
    columns = feature_columns or [
        column for column in frame.columns if column not in excluded
    ]
    unknown = sorted(set(columns) - set(frame.columns))
    if unknown:
        raise ValueError(f"Unknown feature columns: {unknown}")
    if not columns:
        raise ValueError("At least one feature column is required")

    numeric = train[columns].select_dtypes(include=["number", "bool"]).columns.tolist()
    categorical = [column for column in columns if column not in numeric]
    preprocessor = ColumnTransformer(
        transformers=[
            (
                "numeric",
                Pipeline(
                    [
                        ("impute", SimpleImputer(strategy="median")),
                        ("scale", StandardScaler()),
                    ]
                ),
                numeric,
            ),
            (
                "categorical",
                Pipeline(
                    [
                        ("impute", SimpleImputer(strategy="most_frequent")),
                        ("onehot", OneHotEncoder(handle_unknown="ignore")),
                    ]
                ),
                categorical,
            ),
        ],
        remainder="drop",
    )
    model = Pipeline(
        [
            ("preprocess", preprocessor),
            (
                "classifier",
                LogisticRegression(
                    max_iter=2000, class_weight="balanced", random_state=42
                ),
            ),
        ]
    )
    model.fit(train[columns], train["_label"])
    predictions = model.predict(test[columns])
    return {
        "schema_version": "public-dataset-offline-validation-v1",
        "source": {
            "source_id": source_id,
            "license_or_terms": license_text,
            "input_sha256": _sha256(input_path),
            "domain": domain,
            "network_access": False,
        },
        "data": {
            "rows_total": int(len(frame)),
            "train_rows": int(len(train)),
            "test_rows": int(len(test)),
            "feature_columns": columns,
            "numeric_columns": numeric,
            "categorical_columns": categorical,
            "time_min_utc": frame["_timestamp"].min().isoformat(),
            "time_max_utc": frame["_timestamp"].max().isoformat(),
            "time_split_boundary_utc": test["_timestamp"].min().isoformat(),
        },
        "metrics": _metrics(test["_label"], predictions),
        "limitations": [
            "This is offline evidence, not a deployment or production safety claim.",
            "The provider license and data dictionary must be independently reviewed.",
            "No identity, credential, token, or raw sensitive field should be committed.",
            "Labels, preprocessing, and class prevalence may differ from the synthetic lab.",
        ],
        "synthetic_data_only": False,
        "public_data_offline_only": True,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--label-column", required=True)
    parser.add_argument("--timestamp-column", required=True)
    parser.add_argument("--source-id", required=True)
    parser.add_argument("--license", dest="license_text", required=True)
    parser.add_argument("--domain", choices=("authentication", "api"), required=True)
    parser.add_argument("--feature-columns", default=None)
    parser.add_argument("--test-fraction", type=float, default=0.2)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    features = (
        [item.strip() for item in args.feature_columns.split(",") if item.strip()]
        if args.feature_columns
        else None
    )
    report = validate(
        args.input,
        label_column=args.label_column,
        timestamp_column=args.timestamp_column,
        source_id=args.source_id,
        license_text=args.license_text,
        domain=args.domain,
        test_fraction=args.test_fraction,
        feature_columns=features,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Offline validation written to {args.output}")


if __name__ == "__main__":
    main()
