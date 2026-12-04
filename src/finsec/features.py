from __future__ import annotations

import numpy as np
import pandas as pd


MODEL_FEATURES = [
    "amount_log",
    "hour_sin",
    "hour_cos",
    "is_new_device",
    "is_new_country",
    "failed_logins_24h",
    "transactions_1h",
    "api_calls_5m",
    "account_age_days",
    "amount_zscore",
]


def feature_matrix(events: pd.DataFrame) -> pd.DataFrame:
    """Return only pre-decision numeric features used by the ML model."""

    missing = sorted(set(MODEL_FEATURES) - set(events.columns))
    if missing:
        raise ValueError(f"Missing model features: {missing}")
    return events[MODEL_FEATURES].astype(float)
