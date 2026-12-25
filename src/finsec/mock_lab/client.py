from __future__ import annotations

import json
import ipaddress
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

ALLOWED_HOSTS = {"127.0.0.1", "::1", "localhost"}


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
        if parsed.username is not None or parsed.password is not None:
            raise UnsafeTargetError("Credentials are forbidden in mock target URLs")
        if parsed.params:
            raise UnsafeTargetError("URL parameters are forbidden in mock target URLs")
        if parsed.query or parsed.fragment:
            raise UnsafeTargetError("Base URL must not include query or fragment")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not 1 <= port <= 65535:
            raise UnsafeTargetError("Mock target URL must include a valid port")
        self._assert_resolves_to_loopback(parsed.hostname, port)
        self.base_url = base_url.rstrip("/")
        self.budget = budget or RequestBudget()
        self.delay_seconds = max(0.0, delay_seconds)
        self.timeout_seconds = timeout_seconds
        # Do not inherit HTTP(S)_PROXY/ALL_PROXY from the host environment.
        # Proxy use would defeat the loopback boundary even when the URL looks
        # local.
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirect(),
        )

    @staticmethod
    def _assert_resolves_to_loopback(hostname: str | None, port: int) -> None:
        if hostname in {"127.0.0.1", "::1"}:
            return
        if hostname != "localhost":
            raise UnsafeTargetError("Only literal loopback or localhost is allowed")
        try:
            infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise UnsafeTargetError("Mock target hostname did not resolve") from exc
        addresses = {str(info[4][0]).split("%", 1)[0] for info in infos}
        if not addresses or any(
            not ipaddress.ip_address(address).is_loopback for address in addresses
        ):
            raise UnsafeTargetError(
                f"Mock target hostname resolved outside loopback: {sorted(addresses)}"
            )

    def _url(self, path: str) -> str:
        if not path.startswith("/"):
            raise UnsafeTargetError("Path must start with '/'")
        url = urllib.parse.urljoin(self.base_url + "/", path.lstrip("/"))
        parsed = urllib.parse.urlparse(url)
        base = urllib.parse.urlparse(self.base_url)
        if parsed.hostname not in ALLOWED_HOSTS:
            raise UnsafeTargetError("Request escaped the loopback host")
        if parsed.username is not None or parsed.password is not None:
            raise UnsafeTargetError("Request URL contains forbidden credentials")
        port = base.port or (443 if base.scheme == "https" else 80)
        self._assert_resolves_to_loopback(parsed.hostname, parsed.port or port)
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
