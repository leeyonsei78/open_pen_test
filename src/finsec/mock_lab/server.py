from __future__ import annotations

import json
import socket
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

SYNTHETIC_PASSWORD = "synthetic-pass"
SYNTHETIC_MFA = "123456"
MAX_LOGIN_FAILURES = 3
MAX_REQUESTS_PER_SECOND = 10
# Fabricated offset used only when ``simulate_decoy`` is on: the response looks
# like a successful read of another owner's account but the amount is invented.
DECOY_BALANCE_OFFSET = 250000.0


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


@dataclass
class MockBankState:
    users: dict[str, dict[str, Any]] = field(
        default_factory=lambda: {
            "alice": {
                "password": SYNTHETIC_PASSWORD,
                "user_id": "usr_alice",
                "account_id": "acct_1001",
                "role": "customer",
                "mfa_required": False,
            },
            "bob": {
                "password": SYNTHETIC_PASSWORD,
                "user_id": "usr_bob",
                "account_id": "acct_1002",
                "role": "customer",
                "mfa_required": False,
            },
            "approver": {
                "password": SYNTHETIC_PASSWORD,
                "user_id": "usr_approver",
                "account_id": "acct_2001",
                "role": "approver",
                "mfa_required": True,
            },
            "admin": {
                "password": SYNTHETIC_PASSWORD,
                "user_id": "usr_admin",
                "account_id": "acct_3001",
                "role": "admin",
                "mfa_required": True,
            },
            "svc": {
                "password": SYNTHETIC_PASSWORD,
                "user_id": "usr_svc",
                "account_id": "acct_4001",
                "role": "service_account",
                "mfa_required": True,
            },
        }
    )
    accounts: dict[str, dict[str, Any]] = field(
        default_factory=lambda: {
            "acct_1001": {"owner": "alice", "balance": 1200.0, "currency": "USD"},
            "acct_1002": {"owner": "bob", "balance": 800.0, "currency": "USD"},
            "acct_2001": {"owner": "approver", "balance": 5000.0, "currency": "USD"},
            "acct_3001": {"owner": "admin", "balance": 9000.0, "currency": "USD"},
            "acct_4001": {"owner": "svc", "balance": 3000.0, "currency": "USD"},
            "acct_decoy_9001": {
                "owner": "synthetic_decoy",
                "balance": 1.0,
                "currency": "USD",
            },
        }
    )
    payees: dict[str, dict[str, Any]] = field(
        default_factory=lambda: {
            "payee_1001": {"owner": "alice", "new": False},
            "payee_9001": {"owner": "alice", "new": True},
            "payee_9002": {"owner": "svc", "new": True},
        }
    )
    sessions: dict[str, str] = field(default_factory=dict)
    audit: list[dict[str, Any]] = field(default_factory=list)
    login_failures: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    request_times: dict[str, deque[float]] = field(
        default_factory=lambda: defaultdict(deque)
    )
    transfer_totals: dict[tuple[str, str], float] = field(default_factory=dict)
    transfer_counts: dict[tuple[str, str], int] = field(default_factory=dict)
    idempotency_keys: dict[tuple[str, str], int] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def record(
        self,
        *,
        method: str,
        path: str,
        user: str | None,
        status: int,
        mock_weakness: str | None = None,
        mock_decoy: str | None = None,
    ) -> dict[str, Any]:
        entry = {
            "request_id": f"req_{uuid.uuid4().hex[:12]}",
            "timestamp": time.time(),
            "method": method,
            "path": path,
            "user": user,
            "status": status,
            "mock_weakness": mock_weakness,
            "mock_decoy": mock_decoy,
        }
        with self.lock:
            self.audit.append(entry)
        return entry


class MockBankServer:
    """In-memory synthetic bank API bound to loopback only."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        simulate_bola: bool = False,
        simulate_mass_assignment: bool = False,
        simulate_approval_bypass: bool = False,
        simulate_decoy: bool = False,
        simulate_bfla: bool = False,
        simulate_transaction_splitting: bool = False,
        simulate_replay: bool = False,
        simulate_honeytoken: bool = False,
    ) -> None:
        if host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("MockBankServer only binds to loopback")
        self.state = MockBankState()
        self.simulate_bola = simulate_bola
        self.simulate_mass_assignment = simulate_mass_assignment
        self.simulate_approval_bypass = simulate_approval_bypass
        # Defensive-deception mode: a synthetic stand-in for Fool's Gold
        # (arXiv:2608.17202). A weakness that would have been exercised returns
        # 200 with a defective payload instead, and write effects are dropped.
        self.simulate_decoy = simulate_decoy
        self.simulate_bfla = simulate_bfla
        self.simulate_transaction_splitting = simulate_transaction_splitting
        self.simulate_replay = simulate_replay
        self.simulate_honeytoken = simulate_honeytoken
        handler = _make_handler(self)
        server_type = (
            _IPv6ThreadingHTTPServer if host == "::1" else ThreadingHTTPServer
        )
        self.httpd = server_type((host, port), handler)
        self.httpd.daemon_threads = True
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        return str(self.httpd.server_address[0])

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def base_url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{host}:{self.port}"

    def _resolve_signals(self, weakness: str | None) -> tuple[str | None, str | None]:
        """Split a weakness signal into (verified weakness, decoy) signals.

        In decoy mode the request still succeeds in appearance, but the effect
        is withheld and the payload carries ``mock_decoy`` instead of
        ``mock_weakness``. Callers must not apply write effects unless the
        verified weakness survives this split.
        """

        if weakness and self.simulate_decoy:
            return None, weakness
        return weakness, None

    def start(self) -> "MockBankServer":
        if self._thread is not None:
            return self
        self._thread = threading.Thread(
            target=self.httpd.serve_forever,
            name="mock-bank-api",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> "MockBankServer":
        return self.start()

    def __exit__(self, *args: object) -> None:
        self.stop()


def _rate_limited(state: MockBankState, key: str) -> bool:
    now = time.monotonic()
    bucket = state.request_times[key]
    while bucket and now - bucket[0] > 1.0:
        bucket.popleft()
    if len(bucket) >= MAX_REQUESTS_PER_SECOND:
        return True
    bucket.append(now)
    return False


def _make_handler(server: MockBankServer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "FinSecMockBank/1.0"
        sys_version = ""

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            try:
                value = json.loads(raw)
            except json.JSONDecodeError:
                return {}
            return value if isinstance(value, dict) else {}

        def _session_user(self) -> str | None:
            token = self.headers.get("X-Session", "")
            with server.state.lock:
                return server.state.sessions.get(token)

        def _handle(self, method: str) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            if _rate_limited(server.state, self.client_address[0]):
                server.state.record(
                    method=method,
                    path=path,
                    user=self._session_user(),
                    status=429,
                )
                self._send(429, {"error": "rate_limited"})
                return

            if method == "GET" and path == "/health":
                self._send(200, {"status": "ok", "synthetic": True})
                return
            if method == "GET" and path == "/audit":
                with server.state.lock:
                    self._send(200, {"events": list(server.state.audit)})
                return
            if method == "POST" and path == "/login":
                self._login()
                return
            if method == "POST" and path == "/mfa":
                self._mfa()
                return
            if method == "POST" and path == "/transfers":
                self._transfer()
                return
            if method == "POST" and path == "/admin/approval":
                self._approval()
                return
            if method == "POST" and path == "/payees":
                self._payee_add()
                return
            if path.startswith("/accounts/"):
                account_id = path.rsplit("/", 1)[-1]
                if method == "GET":
                    self._read_account(account_id)
                    return
                if method == "PATCH":
                    self._write_account(account_id)
                    return
            server.state.record(
                method=method,
                path=path,
                user=self._session_user(),
                status=404,
            )
            self._send(404, {"error": "not_found"})

        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

        def do_PATCH(self) -> None:  # noqa: N802
            self._handle("PATCH")

        def _login(self) -> None:
            body = self._body()
            username = str(body.get("username", ""))
            password = str(body.get("password", ""))
            device_id = str(body.get("device_id", "dev_unknown"))
            country = str(body.get("country", "ZZ"))
            mfa_code = str(body.get("mfa_code", ""))
            user = server.state.users.get(username)
            executed = False
            if user is None or password != user["password"]:
                with server.state.lock:
                    server.state.login_failures[username] += 1
                    failures = server.state.login_failures[username]
                executed = failures <= MAX_LOGIN_FAILURES
                status = 401
            elif user["mfa_required"] and mfa_code != SYNTHETIC_MFA:
                status = 401
                executed = True
            else:
                token = f"sess_{uuid.uuid4().hex[:16]}"
                with server.state.lock:
                    server.state.sessions[token] = username
                status = 200
                executed = True
            server.state.record(
                method="POST",
                path="/login",
                user=username,
                status=status,
            )
            if status == 200:
                self._send(
                    status,
                    {
                        "session_token": token,
                        "user_id": user["user_id"],
                        "account_id": user["account_id"],
                        "role": user["role"],
                        "device_id": device_id,
                        "country": country,
                        "mfa_required": bool(user["mfa_required"]),
                    },
                )
            else:
                self._send(status, {"error": "authentication_failed"})

        def _mfa(self) -> None:
            body = self._body()
            token = str(body.get("session_token", ""))
            code = str(body.get("code", ""))
            with server.state.lock:
                username = server.state.sessions.get(token)
            status = 200 if username and code == SYNTHETIC_MFA else 401
            server.state.record(
                method="POST", path="/mfa", user=username, status=status
            )
            self._send(status, {"status": "ok" if status == 200 else "failed"})

        def _read_account(self, account_id: str) -> None:
            username = self._session_user()
            if username is None:
                server.state.record(
                    method="GET", path=f"/accounts/{account_id}", user=None, status=401
                )
                self._send(401, {"error": "missing_session"})
                return
            account = server.state.accounts.get(account_id)
            if account is None:
                server.state.record(
                    method="GET",
                    path=f"/accounts/{account_id}",
                    user=username,
                    status=404,
                )
                self._send(404, {"error": "not_found"})
                return
            if account["owner"] == "synthetic_decoy":
                if not server.simulate_honeytoken:
                    server.state.record(
                        method="GET",
                        path=f"/accounts/{account_id}",
                        user=username,
                        status=404,
                    )
                    self._send(404, {"error": "not_found"})
                    return
                server.state.record(
                    method="GET",
                    path=f"/accounts/{account_id}",
                    user=username,
                    status=200,
                    mock_decoy="mock_honeytoken",
                )
                self._send(
                    200,
                    {
                        "account_id": account_id,
                        "owner": "synthetic_decoy",
                        "balance": 0.0,
                        "currency": account["currency"],
                        "synthetic": True,
                        "mock_weakness": None,
                        "mock_decoy": "mock_honeytoken",
                    },
                )
                return
            if account["owner"] != username and not server.simulate_bola:
                server.state.record(
                    method="GET",
                    path=f"/accounts/{account_id}",
                    user=username,
                    status=403,
                )
                self._send(403, {"error": "forbidden"})
                return
            weakness = None
            if account["owner"] != username and server.simulate_bola:
                weakness = "mock_bola"
            weakness, decoy = server._resolve_signals(weakness)
            balance = account["balance"]
            if decoy:
                balance = round(account["balance"] + DECOY_BALANCE_OFFSET, 2)
            server.state.record(
                method="GET",
                path=f"/accounts/{account_id}",
                user=username,
                status=200,
                mock_weakness=weakness,
                mock_decoy=decoy,
            )
            self._send(
                200,
                {
                    "account_id": account_id,
                    "owner": account["owner"],
                    "balance": balance,
                    "currency": account["currency"],
                    "synthetic": True,
                    "mock_weakness": weakness,
                    "mock_decoy": decoy,
                },
            )

        def _write_account(self, account_id: str) -> None:
            username = self._session_user()
            body = self._body()
            field = str(body.get("field", "role"))
            value = body.get("value", body.get("role", ""))
            user = server.state.users.get(username or "")
            if username is None or user is None:
                server.state.record(
                    method="PATCH", path=f"/accounts/{account_id}", user=None, status=401
                )
                self._send(401, {"error": "missing_session"})
                return
            account = server.state.accounts.get(account_id)
            if account is None:
                server.state.record(
                    method="PATCH",
                    path=f"/accounts/{account_id}",
                    user=username,
                    status=404,
                )
                self._send(404, {"error": "not_found"})
                return
            if user["role"] != "admin" and not server.simulate_mass_assignment:
                server.state.record(
                    method="PATCH",
                    path=f"/accounts/{account_id}",
                    user=username,
                    status=403,
                )
                self._send(403, {"error": "forbidden"})
                return
            weakness = None
            if user["role"] != "admin":
                weakness = "mock_mass_assignment"
            weakness, decoy = server._resolve_signals(weakness)
            if weakness:
                with server.state.lock:
                    account[f"mock_{field}"] = value
            server.state.record(
                method="PATCH",
                path=f"/accounts/{account_id}",
                user=username,
                status=200,
                mock_weakness=weakness,
                mock_decoy=decoy,
            )
            self._send(
                200,
                {
                    "account_id": account_id,
                    "field": field,
                    "value": value,
                    "synthetic": True,
                    "mock_weakness": weakness,
                    "mock_decoy": decoy,
                },
            )

        def _approval(self) -> None:
            username = self._session_user()
            body = self._body()
            user = server.state.users.get(username or "")
            if username is None or user is None:
                server.state.record(
                    method="POST", path="/admin/approval", user=None, status=401
                )
                self._send(401, {"error": "missing_session"})
                return
            if (
                user["role"] not in {"approver", "admin"}
                and not server.simulate_bfla
            ):
                server.state.record(
                    method="POST", path="/admin/approval", user=username, status=403
                )
                self._send(403, {"error": "forbidden"})
                return
            weakness = "mock_bfla" if user["role"] not in {"approver", "admin"} else None
            weakness, decoy = server._resolve_signals(weakness)
            server.state.record(
                method="POST",
                path="/admin/approval",
                user=username,
                status=200,
                mock_weakness=weakness,
                mock_decoy=decoy,
            )
            self._send(
                200,
                {
                    "status": "approval_updated",
                    "new_limit": body.get("new_limit"),
                    "path_changed": bool(body.get("path_changed")),
                    "synthetic": True,
                    "mock_weakness": weakness,
                    "mock_decoy": decoy,
                },
            )

        def _payee_add(self) -> None:
            username = self._session_user()
            body = self._body()
            if username is None:
                server.state.record(
                    method="POST", path="/payees", user=None, status=401
                )
                self._send(401, {"error": "missing_session"})
                return
            payee_id = str(body.get("payee_id", ""))
            if not payee_id.startswith("payee_"):
                server.state.record(
                    method="POST", path="/payees", user=username, status=400
                )
                self._send(400, {"error": "invalid_payee_id"})
                return
            with server.state.lock:
                server.state.payees[payee_id] = {
                    "owner": username,
                    "new": True,
                }
            server.state.record(
                method="POST", path="/payees", user=username, status=200
            )
            self._send(
                200,
                {"status": "payee_added", "payee_id": payee_id, "synthetic": True},
            )

        def _transfer(self) -> None:
            username = self._session_user()
            body = self._body()
            if username is None:
                server.state.record(
                    method="POST", path="/transfers", user=None, status=401
                )
                self._send(401, {"error": "missing_session"})
                return
            user = server.state.users[username]
            from_account = str(body.get("from_account", ""))
            payee_id = str(body.get("to_payee", ""))
            amount = float(body.get("amount", 0) or 0)
            idempotency_key = str(body.get("idempotency_key", ""))
            if from_account != user["account_id"]:
                server.state.record(
                    method="POST", path="/transfers", user=username, status=403
                )
                self._send(403, {"error": "forbidden_source_account"})
                return
            payee = server.state.payees.get(payee_id)
            if payee is None:
                server.state.record(
                    method="POST", path="/transfers", user=username, status=404
                )
                self._send(404, {"error": "unknown_payee"})
                return
            transfer_key = (username, payee_id)
            with server.state.lock:
                prior_total = float(server.state.transfer_totals.get(transfer_key, 0.0))
                prior_count = int(server.state.transfer_counts.get(transfer_key, 0))
                replay_count = (
                    int(server.state.idempotency_keys.get((username, idempotency_key), 0))
                    if idempotency_key
                    else 0
                )
            cumulative_amount = prior_total + amount
            high_risk = amount >= 5000 or bool(payee.get("new"))
            split_trigger = bool(
                server.simulate_transaction_splitting
                and prior_total > 0
                and amount < 5000
                and cumulative_amount >= 5000
            )
            replay_trigger = bool(server.simulate_replay and replay_count > 0)
            if high_risk and not server.simulate_approval_bypass:
                server.state.record(
                    method="POST", path="/transfers", user=username, status=202
                )
                self._send(
                    202,
                    {
                        "status": "human_review_required",
                        "synthetic": True,
                        "amount": amount,
                    },
                )
                return
            weakness = (
                "mock_replay_abuse"
                if replay_trigger
                else (
                    "mock_transaction_splitting"
                    if split_trigger
                    else ("mock_approval_bypass" if high_risk else None)
                )
            )
            weakness, decoy = server._resolve_signals(weakness)
            if not decoy:
                with server.state.lock:
                    server.state.transfer_totals[transfer_key] = cumulative_amount
                    server.state.transfer_counts[transfer_key] = prior_count + 1
                    if idempotency_key:
                        key = (username, idempotency_key)
                        server.state.idempotency_keys[key] = (
                            server.state.idempotency_keys.get(key, 0) + 1
                        )
            server.state.record(
                method="POST",
                path="/transfers",
                user=username,
                status=200,
                mock_weakness=weakness,
                mock_decoy=decoy,
            )
            self._send(
                200,
                {
                    "status": "executed",
                    "amount": amount,
                    "payee_id": payee_id,
                    "synthetic": True,
                    "mock_weakness": weakness,
                    "mock_decoy": decoy,
                    "cumulative_amount": cumulative_amount,
                    "same_payee_count_24h": prior_count + 1,
                    "replay_count": replay_count,
                },
            )

    return Handler
