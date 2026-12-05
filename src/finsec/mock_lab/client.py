from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

ALLOWED_HOSTS = {"127.0.0.1", "localhost"}


class UnsafeTargetError(ValueError):
    """Raised when a request would leave the loopback mock lab."""


class RequestBudgetExceeded(RuntimeError):
    """Raised when a campaign exceeds its bounded request budget."""


@dataclass
class RequestBudget:
    max_requests: int = 20
    used: int = 0

    def consume(self) -> None:
        if self.used >= self.max_requests:
            raise RequestBudgetExceeded(
                f"request budget exhausted ({self.max_requests})"
            )
        self.used += 1


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class SafeLoopbackClient:
    """HTTP client that can only reach the loopback mock API."""

    def __init__(
        self,
        base_url: str,
        *,
        budget: RequestBudget | None = None,
        delay_seconds: float = 0.05,
        timeout_seconds: float = 5.0,
    ) -> None:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme not in {"http", "https"}:
            raise UnsafeTargetError("Only http/https loopback URLs are allowed")
        if parsed.hostname not in ALLOWED_HOSTS:
            raise UnsafeTargetError(
                f"Only loopback hosts are allowed, got {parsed.hostname!r}"
            )
        if parsed.query or parsed.fragment:
            raise UnsafeTargetError("Base URL must not include query or fragment")
        self.base_url = base_url.rstrip("/")
        self.budget = budget or RequestBudget()
        self.delay_seconds = max(0.0, delay_seconds)
        self.timeout_seconds = timeout_seconds
        self._opener = urllib.request.build_opener(_NoRedirect())

    def _url(self, path: str) -> str:
        if not path.startswith("/"):
            raise UnsafeTargetError("Path must start with '/'")
        url = urllib.parse.urljoin(self.base_url + "/", path.lstrip("/"))
        parsed = urllib.parse.urlparse(url)
        base = urllib.parse.urlparse(self.base_url)
        if parsed.hostname not in ALLOWED_HOSTS:
            raise UnsafeTargetError("Request escaped the loopback host")
        if parsed.netloc != base.netloc:
            raise UnsafeTargetError("Request escaped the configured mock API")
        return url

    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        session: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.budget.consume()
        if self.delay_seconds:
            time.sleep(self.delay_seconds)
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if session:
            headers["X-Session"] = session
        request = urllib.request.Request(
            self._url(path),
            data=data,
            headers=headers,
            method=method.upper(),
        )
        try:
            with self._opener.open(request, timeout=self.timeout_seconds) as response:
                payload = response.read().decode("utf-8")
                return response.status, json.loads(payload) if payload else {}
        except urllib.error.HTTPError as exc:
            payload = exc.read().decode("utf-8")
            try:
                parsed = json.loads(payload) if payload else {}
            except json.JSONDecodeError:
                parsed = {"error": "non_json_response"}
            return int(exc.code), parsed

    def get(self, path: str, *, session: str | None = None) -> tuple[int, dict[str, Any]]:
        return self.request("GET", path, session=session)

    def post(
        self,
        path: str,
        body: dict[str, Any],
        *,
        session: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        return self.request("POST", path, body=body, session=session)

    def patch(
        self,
        path: str,
        body: dict[str, Any],
        *,
        session: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        return self.request("PATCH", path, body=body, session=session)
