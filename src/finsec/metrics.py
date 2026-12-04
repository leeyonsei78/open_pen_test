from __future__ import annotations

from typing import Iterable

import numpy as np
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score


def calculate_metrics(
    y_true: Iterable[int],
    y_pred: Iterable[int],
    *,
    detection_time_ms: float,
    analysis_time_ms: float,
    n_events: int,
) -> dict[str, float | int]:
    truth = np.asarray(list(y_true), dtype=int)
    pred = np.asarray(list(y_pred), dtype=int)
    tn, fp, fn, tp = confusion_matrix(truth, pred, labels=[0, 1]).ravel()
    positive = tp + fn
    normal = tn + fp
    return {
        "test_events": int(n_events),
        "tp": int(tp),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "detection_rate": float(recall_score(truth, pred, zero_division=0)),
        "precision": float(precision_score(truth, pred, zero_division=0)),
        "recall": float(recall_score(truth, pred, zero_division=0)),
        "f1_score": float(f1_score(truth, pred, zero_division=0)),
        "false_positive_rate": float(fp / normal) if normal else 0.0,
        "false_negative_rate": float(fn / positive) if positive else 0.0,
        "normal_transaction_block_rate": float(fp / normal) if normal else 0.0,
        "detection_time_ms_total": float(detection_time_ms),
        "detection_time_ms_per_event": float(detection_time_ms / max(n_events, 1)),
        "analysis_time_ms_total": float(analysis_time_ms),
        "analysis_time_ms_per_event": float(analysis_time_ms / max(n_events, 1)),
        "analysis_time_ms_per_alert": float(
            analysis_time_ms / max(int(pred.sum()), 1)
        ),
    }
