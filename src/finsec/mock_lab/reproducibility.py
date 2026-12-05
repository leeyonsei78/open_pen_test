from __future__ import annotations

import hashlib
import importlib.metadata
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sklearn_version() -> str:
    try:
        return importlib.metadata.version("scikit-learn")
    except importlib.metadata.PackageNotFoundError:
        return "not-installed"


def _json_request(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    payload = None
    headers = {"Content-Type": "application/json"}
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        url, data=payload, headers=headers, method=method
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        result = json.loads(response.read().decode("utf-8"))
    if not isinstance(result, dict):
        raise ValueError("Ollama response is not an object")
    return result


def _show_url(tags_url: str) -> str:
    parsed = urllib.parse.urlsplit(tags_url)
    path = parsed.path.rsplit("/", 1)[0] + "/show"
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, path, "", "")
    )


def ollama_model_metadata(
    *,
    tags_url: str,
    configured_model: str | None,
    enabled: bool,
    temperature: float,
    seed: int,
    prompt_template_sha256: str,
    request_timeout_seconds: float | None = None,
) -> dict[str, Any]:
    """Collect reproducibility metadata from Ollama /api/tags and /api/show.

    The function records only model tags, digests, and hashes of the /api/show
    response. It never records prompts, credentials, or model contents.
    """

    result: dict[str, Any] = {
        "enabled": enabled,
        "provider": "ollama",
        "configured_model_tag": configured_model,
        "resolved_model_tag": None,
        "digest": None,
        "model_show_sha256": None,
        "model_hash": None,
        "temperature": temperature,
        "seed": seed,
        "prompt_template_sha256": prompt_template_sha256,
        "request_timeout_seconds": request_timeout_seconds,
        "tags_url": tags_url,
        "show_url": _show_url(tags_url),
        "available": False,
        "discovery_error": None,
        "show_error": None,
    }
    if not enabled and not configured_model:
        result["discovery_error"] = "disabled"
        return result

    try:
        tags = _json_request(tags_url)
        models = tags.get("models", [])
        entries = [item for item in models if isinstance(item, dict)]
        names = [str(item.get("name", "")) for item in entries if item.get("name")]
        selected = next(
            (item for item in entries if item.get("name") == configured_model),
            None,
        )
        if selected is None:
            selected = next(
                (item for item in entries if "embed" not in str(item.get("name", ""))),
                None,
            )
        if selected is None:
            raise ValueError("Ollama returned no completion-capable model")
        resolved = str(selected["name"])
        digest = selected.get("digest")
        result["resolved_model_tag"] = resolved
        result["digest"] = digest
        result["available"] = True
        result["available_models"] = names

        try:
            shown = _json_request(
                result["show_url"], method="POST", body={"name": resolved}
            )
            canonical = json.dumps(
                shown, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            )
            show_hash = sha256_text(canonical)
            result["model_show_sha256"] = show_hash
            result["model_hash"] = digest or show_hash
        except (
            urllib.error.URLError,
            TimeoutError,
            json.JSONDecodeError,
            ValueError,
            OSError,
        ) as exc:
            result["show_error"] = f"{type(exc).__name__}: {exc}"
            result["model_hash"] = digest
    except (
        urllib.error.URLError,
        TimeoutError,
        json.JSONDecodeError,
        ValueError,
        KeyError,
        OSError,
    ) as exc:
        result["discovery_error"] = f"{type(exc).__name__}: {exc}"
    return result
