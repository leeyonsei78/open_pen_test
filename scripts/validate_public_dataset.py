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
    average_precision_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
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


def _ece(y_true: pd.Series, y_score: Any, bins: int = 10) -> float:
    labels = y_true.astype(float).to_numpy()
    scores = pd.Series(y_score, index=y_true.index).astype(float).clip(0.0, 1.0)
    values = scores.to_numpy()
    error = 0.0
    for index in range(bins):
        lower = index / bins
        upper = (index + 1) / bins
        members = (values >= lower) & (
            (values < upper) | ((index == bins - 1) & (values <= upper))
        )
        if not members.any():
            continue
        error += members.mean() * abs(values[members].mean() - labels[members].mean())
    return float(error)


def _metrics(y_true: pd.Series, y_pred: Any, y_score: Any) -> dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    labels = y_true.astype(float).to_numpy()
    scores = pd.Series(y_score).astype(float).to_numpy()
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "pr_auc": round(float(average_precision_score(y_true, y_score)), 6),
        "mcc": round(float(matthews_corrcoef(y_true, y_pred)), 6),
        "brier_score": round(
            float(((scores - labels) ** 2).mean()),
            6,
        ),
        "ece": round(_ece(y_true, y_score), 6),
        "false_positive_rate": round(float(fp / (fp + tn)) if fp + tn else 0.0, 6),
        "false_negative_rate": round(float(fn / (fn + tp)) if fn + tp else 0.0, 6),
        "alert_rate": round(float((tp + fp) / len(y_true)) if len(y_true) else 0.0, 6),
        "alert_count": int(tp + fp),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def _select_threshold(
    y_true: pd.Series, scores: Any, target_fpr: float
) -> tuple[float, dict[str, Any]]:
    values = pd.Series(scores, index=y_true.index).astype(float)
    candidates = sorted(set(float(value) for value in values), reverse=True)
    candidates.append(max(candidates, default=0.0) + 1e-12)
    best: tuple[tuple[float, float, float], float, dict[str, Any]] | None = None
    for threshold in candidates:
        predictions = (values >= threshold).astype(int)
        metrics = _metrics(y_true, predictions, values)
        tn, fp, _, _ = confusion_matrix(y_true, predictions, labels=[0, 1]).ravel()
        false_positive_rate = fp / (fp + tn) if fp + tn else 0.0
        if false_positive_rate <= target_fpr:
            rank = (
                metrics["recall"],
                -false_positive_rate,
                -threshold,
            )
            if best is None or rank > best[0]:
                best = (rank, threshold, metrics)
    if best is None:
        raise ValueError("Unable to select a threshold under target_fpr")
    return best[1], best[2]


def _parse_timestamps(values: pd.Series, unit: str) -> pd.Series:
    if unit not in {"auto", "s", "ms", "us", "ns"}:
        raise ValueError("timestamp_unit must be auto, s, ms, us, or ns")
    numeric = pd.to_numeric(values, errors="coerce")
    if unit != "auto" or numeric.notna().all():
        return pd.to_datetime(
            numeric if numeric.notna().all() else values,
            unit="s" if unit == "auto" else unit,
            errors="raise",
            utc=True,
        )
    return pd.to_datetime(values, errors="raise", utc=True)


def validate(
    input_path: Path,
    *,
    label_column: str,
    timestamp_column: str,
    source_id: str,
    license_text: str,
    domain: str,
    test_fraction: float = 0.2,
    validation_fraction: float = 0.1,
    target_fpr: float = 0.01,
    timestamp_unit: str = "auto",
    feature_columns: list[str] | None = None,
) -> dict[str, Any]:
    if not source_id.strip() or not license_text.strip():
        raise ValueError("source_id and license_text are mandatory provenance fields")
    if not 0.1 <= test_fraction <= 0.5:
        raise ValueError("test_fraction must be between 0.1 and 0.5")
    if not 0.05 <= validation_fraction <= 0.3:
        raise ValueError("validation_fraction must be between 0.05 and 0.3")
    if test_fraction + validation_fraction >= 0.8:
        raise ValueError("test_fraction + validation_fraction must be below 0.8")
    if not 0.0 <= target_fpr <= 1.0:
        raise ValueError("target_fpr must be between 0 and 1")
    frame = pd.read_csv(input_path)
    required = {label_column, timestamp_column}
    missing = sorted(required - set(frame.columns))
    if missing:
        raise ValueError(f"Missing required columns: {missing}")
    raw_labels = pd.to_numeric(frame[label_column], errors="raise")
    if raw_labels.isna().any() or not raw_labels.isin([0, 1]).all():
        raise ValueError("label column must contain only binary 0/1 values")
    labels = raw_labels.astype(int)
    timestamps = _parse_timestamps(frame[timestamp_column], timestamp_unit)
    frame = frame.assign(_label=labels, _timestamp=timestamps).sort_values(
        "_timestamp", kind="mergesort"
    )
    if len(frame) < 3:
        raise ValueError("at least three rows are required for time splitting")
    train_end = max(
        1, min(len(frame) - 2, int(len(frame) * (1 - test_fraction - validation_fraction)))
    )
    validation_end = max(
        train_end + 1, min(len(frame) - 1, int(len(frame) * (1 - test_fraction)))
    )
    train = frame.iloc[:train_end].copy()
    validation = frame.iloc[train_end:validation_end].copy()
    test = frame.iloc[validation_end:].copy()
    if any(part["_label"].nunique() < 2 for part in (train, validation, test)):
        raise ValueError("time split must contain both labels in train, validation, and test")

    excluded = {label_column, timestamp_column, "_label", "_timestamp"}
    columns = feature_columns or [
        column for column in frame.columns if column not in excluded
    ]
    unknown = sorted(set(columns) - set(frame.columns))
    if unknown:
        raise ValueError(f"Unknown feature columns: {unknown}")
    forbidden = sorted({label_column, timestamp_column}.intersection(columns))
    if forbidden:
        raise ValueError(
            "label and timestamp columns cannot be used as features: "
            f"{forbidden}"
        )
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
    validation_scores = model.predict_proba(validation[columns])[:, 1]
    threshold, validation_metrics = _select_threshold(
        validation["_label"], validation_scores, target_fpr
    )
    test_scores = model.predict_proba(test[columns])[:, 1]
    predictions = (test_scores >= threshold).astype(int)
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
            "validation_rows": int(len(validation)),
            "test_rows": int(len(test)),
            "feature_columns": columns,
            "numeric_columns": numeric,
            "categorical_columns": categorical,
            "time_min_utc": frame["_timestamp"].min().isoformat(),
            "time_max_utc": frame["_timestamp"].max().isoformat(),
            "validation_split_boundary_utc": validation["_timestamp"].min().isoformat(),
            "test_split_boundary_utc": test["_timestamp"].min().isoformat(),
            "timestamp_unit": timestamp_unit,
        },
        "threshold_selection": {
            "method": "validation_max_recall_under_target_fpr",
            "target_fpr": target_fpr,
            "threshold": threshold,
            "validation_metrics": validation_metrics,
        },
        "metrics": _metrics(test["_label"], predictions, test_scores),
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
    parser.add_argument("--validation-fraction", type=float, default=0.1)
    parser.add_argument("--target-fpr", type=float, default=0.01)
    parser.add_argument(
        "--timestamp-unit", choices=("auto", "s", "ms", "us", "ns"), default="auto"
    )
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
        validation_fraction=args.validation_fraction,
        target_fpr=args.target_fpr,
        timestamp_unit=args.timestamp_unit,
        feature_columns=features,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Offline validation written to {args.output}")


if __name__ == "__main__":
    main()
