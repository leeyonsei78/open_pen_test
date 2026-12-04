from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd


COUNTRIES = np.array(["KR", "JP", "US", "SG", "GB", "DE"])
MERCHANT_CATEGORIES = np.array(
    ["retail", "travel", "food", "digital_goods", "utilities", "health"]
)


@dataclass(frozen=True)
class DatasetBundle:
    events: pd.DataFrame
    train: pd.DataFrame
    validation: pd.DataFrame
    test: pd.DataFrame
    split_times: dict[str, str]


def _profile(rng: np.random.Generator, user_number: int) -> dict:
    typical_amount = float(rng.lognormal(mean=np.log(75), sigma=0.45))
    return {
        "user_id": f"U{user_number:05d}",
        "account_id": f"A{user_number:05d}",
        "device_id": f"D{user_number:05d}",
        "country": str(rng.choice(COUNTRIES)),
        "typical_amount": typical_amount,
        "amount_std": max(15.0, typical_amount * 0.65),
    }


def _normal_event(
    rng: np.random.Generator,
    profile: dict,
    event_number: int,
    start: pd.Timestamp,
    span_days: int,
) -> dict:
    timestamp = start + pd.to_timedelta(
        float(rng.uniform(0, span_days * 24 * 60 * 60)), unit="s"
    )
    amount = float(
        np.clip(
            rng.normal(profile["typical_amount"], profile["amount_std"]),
            3.0,
            650.0,
        )
    )
    return {
        "event_id": f"E{event_number:08d}",
        "user_id": profile["user_id"],
        "account_id": profile["account_id"],
        "device_id": profile["device_id"],
        "country": profile["country"],
        "merchant_category": str(rng.choice(MERCHANT_CATEGORIES)),
        "timestamp": timestamp,
        "amount": round(amount, 2),
        "is_new_device": int(rng.random() < 0.015),
        "is_new_country": int(rng.random() < 0.008),
        "failed_logins_24h": int(rng.poisson(0.25)),
        "transactions_1h": int(1 + rng.poisson(0.7)),
        "api_calls_5m": int(1 + rng.poisson(2.0)),
        "account_age_days": int(rng.integers(60, 2400)),
        "label": 0,
        "scenario": "normal",
    }


def _anomaly_event(
    rng: np.random.Generator,
    profile: dict,
    event_number: int,
    start: pd.Timestamp,
    span_days: int,
    scenario: str,
) -> dict:
    timestamp = start + pd.to_timedelta(
        float(rng.uniform(0, span_days * 24 * 60 * 60)), unit="s"
    )
    country = profile["country"]
    device_id = profile["device_id"]
    new_country = 0
    new_device = 0
    failed_logins = int(rng.integers(0, 3))
    transactions_1h = int(rng.integers(1, 4))
    api_calls = int(rng.integers(1, 8))
    amount = float(rng.uniform(200, 900))

    if scenario == "account_takeover":
        country = str(rng.choice(COUNTRIES[COUNTRIES != profile["country"]]))
        device_id = f"DX{event_number:08d}"
        new_country = 1
        new_device = 1
        failed_logins = int(rng.integers(5, 12))
        amount = float(rng.uniform(1200, 6500))
    elif scenario == "transaction_burst":
        transactions_1h = int(rng.integers(7, 15))
        api_calls = int(rng.integers(10, 30))
        amount = float(rng.uniform(150, 1400))
    elif scenario == "amount_spike":
        amount = float(rng.uniform(2200, 9000))
        failed_logins = int(rng.integers(0, 5))
    elif scenario == "location_device_shift":
        country = str(rng.choice(COUNTRIES[COUNTRIES != profile["country"]]))
        device_id = f"DX{event_number:08d}"
        new_country = 1
        new_device = 1
        amount = float(rng.uniform(900, 4200))
        api_calls = int(rng.integers(3, 15))

    return {
        "event_id": f"E{event_number:08d}",
        "user_id": profile["user_id"],
        "account_id": profile["account_id"],
        "device_id": device_id,
        "country": country,
        "merchant_category": str(rng.choice(MERCHANT_CATEGORIES)),
        "timestamp": timestamp,
        "amount": round(amount, 2),
        "is_new_device": new_device,
        "is_new_country": new_country,
        "failed_logins_24h": failed_logins,
        "transactions_1h": transactions_1h,
        "api_calls_5m": api_calls,
        "account_age_days": int(rng.integers(60, 2400)),
        "label": 1,
        "scenario": scenario,
    }


def _add_features(events: pd.DataFrame, profiles: dict[str, dict]) -> pd.DataFrame:
    result = events.copy()
    result["timestamp"] = pd.to_datetime(result["timestamp"], utc=True)
    result["hour"] = result["timestamp"].dt.hour
    result["day_of_week"] = result["timestamp"].dt.dayofweek
    typical = result["user_id"].map(
        {key: value["typical_amount"] for key, value in profiles.items()}
    )
    std = result["user_id"].map(
        {key: value["amount_std"] for key, value in profiles.items()}
    )
    result["amount_zscore"] = (result["amount"] - typical) / std
    result["amount_log"] = np.log1p(result["amount"])
    result["hour_sin"] = np.sin(2 * np.pi * result["hour"] / 24)
    result["hour_cos"] = np.cos(2 * np.pi * result["hour"] / 24)
    return result.sort_values(["timestamp", "event_id"]).reset_index(drop=True)


def generate_dataset(
    *,
    n_users: int = 250,
    normal_per_user: int = 80,
    anomaly_count: int = 800,
    seed: int = 42,
) -> DatasetBundle:
    """Generate a deterministic, fully synthetic event dataset."""

    if n_users < 4 or normal_per_user < 2 or anomaly_count < 4:
        raise ValueError("Dataset parameters are too small for time-based evaluation.")

    rng = np.random.default_rng(seed)
    start = pd.Timestamp("2025-01-01T00:00:00Z")
    span_days = 31
    profiles = {
        f"U{number:05d}": _profile(rng, number)
        for number in range(1, n_users + 1)
    }

    rows: list[dict] = []
    event_number = 1
    for profile in profiles.values():
        for _ in range(normal_per_user):
            rows.append(
                _normal_event(rng, profile, event_number, start, span_days)
            )
            event_number += 1

    scenarios = np.array(
        [
            "account_takeover",
            "transaction_burst",
            "amount_spike",
            "location_device_shift",
        ]
    )
    for _ in range(anomaly_count):
        profile = profiles[str(rng.choice(list(profiles.keys())))]
        scenario = str(rng.choice(scenarios))
        rows.append(
            _anomaly_event(
                rng, profile, event_number, start, span_days, scenario
            )
        )
        event_number += 1

    events = _add_features(pd.DataFrame(rows), profiles)
    timestamps = events["timestamp"].sort_values()
    first_boundary = timestamps.iloc[int(len(timestamps) * 0.60)]
    second_boundary = timestamps.iloc[int(len(timestamps) * 0.80)]

    train = events[events["timestamp"] <= first_boundary].copy()
    validation = events[
        (events["timestamp"] > first_boundary)
        & (events["timestamp"] <= second_boundary)
    ].copy()
    test = events[events["timestamp"] > second_boundary].copy()

    if train["label"].nunique() < 2 or test["label"].nunique() < 2:
        raise RuntimeError("Generated splits do not contain both classes.")

    split_times = {
        "train_end": first_boundary.isoformat(),
        "validation_end": second_boundary.isoformat(),
        "test_end": events["timestamp"].max().isoformat(),
    }
    return DatasetBundle(events, train, validation, test, split_times)
