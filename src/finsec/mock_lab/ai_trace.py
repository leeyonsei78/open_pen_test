from __future__ import annotations

import copy
import threading
from datetime import datetime, timezone
from typing import Any

from finsec.mock_lab.reproducibility import sha256_text

TRACE_SCHEMA_VERSION = "ai-interaction-v1"


def response_usage(response: dict[str, Any]) -> dict[str, int]:
    """Keep Ollama's token and duration counters without storing model blobs."""

    keys = (
        "prompt_eval_count",
        "eval_count",
        "total_duration",
        "load_duration",
        "prompt_eval_duration",
        "eval_duration",
    )
    return {
        key: int(response[key])
        for key in keys
        if isinstance(response.get(key), (int, float))
    }


class AITraceRecorder:
    """Thread-safe recorder for synthetic attacker/defender LLM interactions."""

    def __init__(self) -> None:
        self._records: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def record(self, record: dict[str, Any]) -> None:
        with self._lock:
            sequence = len(self._records)
            item = copy.deepcopy(record)
            item.setdefault("schema_version", TRACE_SCHEMA_VERSION)
            item["trace_sequence"] = sequence
            item.setdefault(
                "recorded_at", datetime.now(timezone.utc).isoformat()
            )
            self._records.append(item)

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._records)

    def stats(self) -> dict[str, int]:
        """Return lightweight counters without copying raw prompts/responses."""

        with self._lock:
            defender = [
                record for record in self._records if record.get("role") == "defender"
            ]
            attacker = [
                record for record in self._records if record.get("role") == "attacker"
            ]
            return {
                "records": len(self._records),
                "defender_records": len(defender),
                "attacker_records": len(attacker),
                "defender_calls": sum(
                    bool(record.get("gate_called")) for record in defender
                )
                if any("gate_called" in record for record in defender)
                else len(defender),
                "defender_gate_skips": sum(
                    bool(record.get("gate_skipped")) for record in defender
                ),
                "defender_timeouts": sum(
                    "timeout" in str(record.get("error", "")).lower()
                    for record in defender
                ),
                "defender_fallbacks": sum(
                    bool(record.get("fallback")) for record in defender
                ),
                "attacker_calls": len(attacker),
                "attacker_failures": sum(
                    bool(record.get("error")) for record in attacker
                ),
            }


def prompt_metadata(prompt: str) -> dict[str, str]:
    return {
        "prompt": prompt,
        "prompt_sha256": sha256_text(prompt),
    }


def response_metadata(raw_response: str | None) -> dict[str, str | None]:
    return {
        "response_raw": raw_response,
        "response_sha256": (
            sha256_text(raw_response) if raw_response is not None else None
        ),
    }
