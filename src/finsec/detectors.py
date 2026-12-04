from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from .features import feature_matrix


@dataclass
class Prediction:
    frame: pd.DataFrame
    detection_time_ms: float
    analysis_time_ms: float


def _join_reasons(row: pd.Series) -> str:
    reasons: list[str] = []
    if row["failed_logins_24h"] >= 5:
        reasons.append("repeated_authentication_failures")
    if row["is_new_device"] and row["amount_zscore"] >= 3:
        reasons.append("new_device_high_amount")
    if row["is_new_country"] and row["amount_zscore"] >= 2:
        reasons.append("new_country_high_amount")
    if row["transactions_1h"] >= 6:
        reasons.append("transaction_burst")
    if row["api_calls_5m"] >= 18:
        reasons.append("api_call_burst")
    if row["amount_zscore"] >= 5:
        reasons.append("amount_spike")
    return ";".join(reasons)


class RuleDetector:
    name = "rules"

    def fit(self, train: pd.DataFrame) -> "RuleDetector":
        return self

    def predict(self, events: pd.DataFrame) -> Prediction:
        started = time.perf_counter()
        result = events[["event_id", "label", "scenario"]].copy()
        result["reasons"] = events.apply(_join_reasons, axis=1)
        result["risk_score"] = (
            events["failed_logins_24h"].ge(5).astype(float) * 0.25
            + (
                events["is_new_device"].eq(1)
                & events["amount_zscore"].ge(3)
            ).astype(float)
            * 0.25
            + (
                events["is_new_country"].eq(1)
                & events["amount_zscore"].ge(2)
            ).astype(float)
            * 0.20
            + events["transactions_1h"].ge(6).astype(float) * 0.15
            + events["api_calls_5m"].ge(18).astype(float) * 0.10
            + events["amount_zscore"].ge(5).astype(float) * 0.15
        ).clip(0, 1)
        result["y_pred"] = (result["reasons"] != "").astype(int)
        result["analysis_text"] = ""
        result["recommended_action"] = np.where(
            result["y_pred"].eq(1), "human_review", "allow"
        )
        elapsed = (time.perf_counter() - started) * 1000
        return Prediction(result, elapsed, 0.0)


class MLDetector:
    name = "machine_learning"

    def __init__(self) -> None:
        self.model = make_pipeline(
            StandardScaler(),
            LogisticRegression(
                max_iter=1000, class_weight="balanced", random_state=42
            ),
        )

    def fit(self, train: pd.DataFrame) -> "MLDetector":
        self.model.fit(feature_matrix(train), train["label"].astype(int))
        return self

    def predict(self, events: pd.DataFrame) -> Prediction:
        started = time.perf_counter()
        probabilities = self.model.predict_proba(feature_matrix(events))[:, 1]
        result = events[["event_id", "label", "scenario"]].copy()
        result["risk_score"] = probabilities
        result["y_pred"] = (probabilities >= 0.5).astype(int)
        result["reasons"] = np.where(
            result["y_pred"].eq(1), "ml_risk_above_threshold", ""
        )
        result["analysis_text"] = ""
        result["recommended_action"] = np.where(
            result["y_pred"].eq(1), "human_review", "allow"
        )
        elapsed = (time.perf_counter() - started) * 1000
        return Prediction(result, elapsed, 0.0)


class HybridDetector:
    name = "rules_plus_machine_learning"

    def __init__(self) -> None:
        self.rules = RuleDetector()
        self.ml = MLDetector()

    def fit(self, train: pd.DataFrame) -> "HybridDetector":
        self.rules.fit(train)
        self.ml.fit(train)
        return self

    def predict(self, events: pd.DataFrame) -> Prediction:
        started = time.perf_counter()
        rules = self.rules.predict(events).frame
        ml = self.ml.predict(events).frame
        result = events[["event_id", "label", "scenario"]].copy()
        result["risk_score"] = (
            0.45 * rules["risk_score"].to_numpy()
            + 0.55 * ml["risk_score"].to_numpy()
        ).clip(0, 1)
        result["y_pred"] = (
            rules["y_pred"].to_numpy().astype(bool)
            | ml["y_pred"].to_numpy().astype(bool)
        ).astype(int)
        result["reasons"] = [
            ";".join(filter(None, [rule_reason, ml_reason]))
            for rule_reason, ml_reason in zip(
                rules["reasons"], ml["reasons"], strict=True
            )
        ]
        result["analysis_text"] = ""
        result["recommended_action"] = np.where(
            result["y_pred"].eq(1), "human_review", "allow"
        )
        elapsed = (time.perf_counter() - started) * 1000
        return Prediction(result, elapsed, 0.0)


class AnalystAssistant:
    """Safe local analysis assistant with optional localhost Ollama support."""

    def __init__(
        self,
        mode: str = "template",
        ollama_model: str = "llama3.1:8b",
        max_ollama_alerts: int = 100,
    ) -> None:
        if mode not in {"template", "ollama"}:
            raise ValueError("assistant mode must be 'template' or 'ollama'")
        self.mode = mode
        self.ollama_model = ollama_model
        self.max_ollama_alerts = max_ollama_alerts
        self._ollama_calls = 0

    def _template(self, row: pd.Series) -> str:
        reasons = row["reasons"] or "model_risk_above_threshold"
        action = (
            "사람 승인 후 추가 인증 또는 일시 보류를 검토"
            if row["y_pred"]
            else "현재 신호만으로는 차단하지 않고 모니터링"
        )
        return (
            f"합성 이벤트 {row['event_id']}의 위험점수는 "
            f"{row['risk_score']:.3f}입니다. 근거: {reasons}. "
            f"권고: {action}. 자동 영구차단은 수행하지 않습니다."
        )

    def _ollama(self, row: pd.Series) -> str | None:
        if self._ollama_calls >= self.max_ollama_alerts:
            return None
        prompt = (
            "You are a defensive SOC analyst. Analyze this SYNTHETIC financial "
            "security alert only. Do not provide exploit instructions. Return "
            "one concise Korean sentence with evidence and a human-review action. "
            f"event={row['event_id']}, risk={row['risk_score']:.3f}, "
            f"reasons={row['reasons']}, scenario={row['scenario']}"
        )
        payload = json.dumps(
            {
                "model": self.ollama_model,
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": 0, "seed": 42},
            }
        ).encode("utf-8")
        request = urllib.request.Request(
            "http://127.0.0.1:11434/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                data = json.loads(response.read().decode("utf-8"))
            self._ollama_calls += 1
            return str(data.get("response", "")).strip() or None
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
            return None

    def explain(self, row: pd.Series) -> str:
        if self.mode == "ollama":
            generated = self._ollama(row)
            if generated:
                return generated
        return self._template(row)


class HybridWithAnalystAssistant(HybridDetector):
    name = "rules_ml_with_ai_assistant"

    def __init__(
        self,
        assistant_mode: str = "template",
        ollama_model: str = "llama3.1:8b",
        max_ollama_alerts: int = 100,
    ) -> None:
        super().__init__()
        self.assistant = AnalystAssistant(
            assistant_mode, ollama_model, max_ollama_alerts
        )

    def predict(self, events: pd.DataFrame) -> Prediction:
        prediction = super().predict(events)
        started = time.perf_counter()
        result = prediction.frame.copy()
        result["analysis_text"] = [
            self.assistant.explain(row)
            if row["y_pred"]
            else "정상으로 분류되어 생성형 분석을 호출하지 않음"
            for _, row in result.iterrows()
        ]
        result["recommended_action"] = np.where(
            result["y_pred"].eq(1), "human_review", "allow"
        )
        analysis_elapsed = (time.perf_counter() - started) * 1000
        return Prediction(result, prediction.detection_time_ms, analysis_elapsed)
