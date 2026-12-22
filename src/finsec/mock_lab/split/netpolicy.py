"""Network policy for the split deployment.

Every non-loopback address must be passed explicitly, must be a private
(RFC 1918) IPv4 unicast address, and only one peer address is accepted. Public
addresses, wildcard binds outside a container, host names other than
``localhost`` and port ranges are refused.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass

LOOPBACK_HOSTS = {"127.0.0.1", "localhost"}
DEFAULT_SPLIT_PORT = 18080
TOKEN_HEADER = "X-FinSec-Run-Token"
TOKEN_ENV = "FINSEC_SPLIT_TOKEN"
MIN_TOKEN_LENGTH = 32
_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


class SplitPolicyError(ValueError):
    """Raised when a split-deployment address, port or token is not allowed."""


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def require_private_ipv4(value: str, *, what: str) -> str:
    """Return ``value`` if it is one private RFC 1918 IPv4 address."""

    text = str(value).strip()
    try:
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise SplitPolicyError(
            f"{what} must be one IPv4 address, got {value!r}"
        ) from exc
    if address.version != 4:
        raise SplitPolicyError(f"{what} must be IPv4, got {text}")
    if not any(address in network for network in _PRIVATE_NETWORKS):
        raise SplitPolicyError(
            f"{what} must be a private RFC 1918 address (10/8, 172.16/12, "
            f"192.168/16), got {text}"
        )
    if str(address).endswith(".0") or str(address).endswith(".255"):
        raise SplitPolicyError(f"{what} must be a host address, got {text}")
    return str(address)


def require_port(value: int) -> int:
    port = int(value)
    if not 1024 <= port <= 65535:
        raise SplitPolicyError(f"port must be 1024-65535, got {value}")
    return port


@dataclass(frozen=True)
class GatewayPolicy:
    """Where the gateway listens and which single peer it serves."""

    bind_host: str
    port: int
    allowed_client_ip: str
    nat_peer_ip: str | None = None
    token: str | None = None
    container_bind: bool = False

    @property
    def lan_mode(self) -> bool:
        return not is_loopback(self.allowed_client_ip)

    @property
    def accepted_peers(self) -> frozenset[str]:
        peers = {self.allowed_client_ip}
        if self.nat_peer_ip:
            peers.add(self.nat_peer_ip)
        return frozenset(peers)

    def peer_allowed(self, peer_ip: str) -> bool:
        return peer_ip in self.accepted_peers

    def describe(self) -> dict[str, object]:
        """Policy without the token, for run_config and the environment record."""

        return {
            "bind_host": self.bind_host,
            "port": self.port,
            "allowed_client_ip": self.allowed_client_ip,
            "nat_peer_ip": self.nat_peer_ip,
            "container_bind": self.container_bind,
            "lan_mode": self.lan_mode,
            "token_required": self.token is not None,
        }


def build_gateway_policy(
    *,
    bind_host: str = "127.0.0.1",
    port: int = DEFAULT_SPLIT_PORT,
    allowed_client_ip: str = "127.0.0.1",
    nat_peer_ip: str | None = None,
    token: str | None = None,
    allow_container_bind: bool = False,
) -> GatewayPolicy:
    """Validate the gateway's network settings.

    - Loopback bind with a loopback peer is the default (no token needed).
    - A LAN peer requires a token of at least 32 characters.
    - ``bind_host`` may be loopback, one private IPv4 address, or ``0.0.0.0``
      inside a container (``allow_container_bind`` and ``FINSEC_CONTAINER=1``),
      where Docker publishes the port on one host LAN address.
    - ``nat_peer_ip`` is for Docker Desktop, which rewrites the source address
      of published-port traffic. It must be private, and then the host
      firewall is the layer that admits only the attacker machine.
    """

    port = require_port(port)
    container_bind = False
    if bind_host == "0.0.0.0":
        if not allow_container_bind or os.environ.get("FINSEC_CONTAINER") != "1":
            raise SplitPolicyError(
                "0.0.0.0 is only for a container whose port Docker publishes on "
                "one host LAN address; pass --allow-container-bind inside the "
                "container"
            )
        container_bind = True
    elif not is_loopback(bind_host):
        bind_host = require_private_ipv4(bind_host, what="--bind-host")
    if is_loopback(allowed_client_ip):
        if not (is_loopback(bind_host) or container_bind):
            raise SplitPolicyError(
                "a LAN --bind-host needs a LAN --allowed-client-ip"
            )
        client = "127.0.0.1"
    else:
        client = require_private_ipv4(allowed_client_ip, what="--allowed-client-ip")
    if nat_peer_ip is not None:
        if not container_bind:
            raise SplitPolicyError("--nat-peer-ip is only for container binds")
        nat_peer_ip = require_private_ipv4(nat_peer_ip, what="--nat-peer-ip")
    lan = not is_loopback(client) or container_bind
    if lan:
        if not token or len(token) < MIN_TOKEN_LENGTH:
            raise SplitPolicyError(
                f"a LAN gateway needs a run token of at least {MIN_TOKEN_LENGTH} "
                f"characters in {TOKEN_ENV}"
            )
    return GatewayPolicy(
        bind_host=bind_host,
        port=port,
        allowed_client_ip=client,
        nat_peer_ip=nat_peer_ip,
        token=token,
        container_bind=container_bind,
    )


@dataclass(frozen=True)
class TargetPolicy:
    """The one gateway address the attacker client may contact."""

    host: str
    port: int
    token: str | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def describe(self) -> dict[str, object]:
        return {
            "gateway_host": self.host,
            "gateway_port": self.port,
            "token_sent": self.token is not None,
        }


def build_target_policy(
    *, gateway_host: str = "127.0.0.1", port: int = DEFAULT_SPLIT_PORT, token: str | None = None
) -> TargetPolicy:
    port = require_port(port)
    if is_loopback(gateway_host):
        return TargetPolicy(host="127.0.0.1", port=port, token=token)
    host = require_private_ipv4(gateway_host, what="--gateway-host")
    if not token or len(token) < MIN_TOKEN_LENGTH:
        raise SplitPolicyError(
            f"a LAN gateway needs the run token ({TOKEN_ENV}, "
            f">= {MIN_TOKEN_LENGTH} characters)"
        )
    return TargetPolicy(host=host, port=port, token=token)
