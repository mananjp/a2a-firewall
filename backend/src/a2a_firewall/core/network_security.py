"""Network-Level Access Control and IP Allowlisting Engine.

Evaluates client IPs against configured CIDR allowlists, inspects network boundaries,
and extracts authentic client IPs across reverse proxies and cloud gateways.

Also decides which addresses the server may contact for a customer: LLM providers,
threat feeds and callbacks must not lead to the network the server itself runs in.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import ipaddress
import logging
import socket
import ssl
import urllib.parse
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

import httpcore
import httpx
from fastapi import Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.core.config import settings
from a2a_firewall.db.models import IpAllowlistEntry, NetworkAccessRule

logger = logging.getLogger(__name__)


def extract_client_ip(request: Request) -> str:
    """The address a request comes from, for IP rules and the audit log.

    Callers can write all of these headers themselves. Only what the proxies in front of the
    server add can be believed: each puts the address that called it at the end of
    X-Forwarded-For.
    """
    if settings.TRUST_CLOUDFLARE_IP:
        cf_ip = request.headers.get("cf-connecting-ip", "").strip()
        if cf_ip:
            return cf_ip

    proxies = settings.TRUSTED_PROXY_COUNT
    if proxies > 0:
        lines = ",".join(request.headers.getlist("x-forwarded-for"))
        addresses = [a.strip() for a in lines.split(",") if a.strip()]
        if addresses:
            return addresses[-min(proxies, len(addresses))]
        x_real_ip = request.headers.get("x-real-ip", "").strip()
        if x_real_ip:
            return x_real_ip

    if request.client and request.client.host:
        return request.client.host.strip()

    return "127.0.0.1"


def ip_in_network(ip_str: str, cidr_or_ip: str) -> bool:
    """Check if an IP string falls inside an IP or CIDR network range."""
    try:
        ip = ipaddress.ip_address(ip_str)
        # Check if single IP matches
        if "/" not in cidr_or_ip:
            target_ip = ipaddress.ip_address(cidr_or_ip)
            return ip == target_ip
        network = ipaddress.ip_network(cidr_or_ip, strict=False)
        return ip in network
    except ValueError:
        return False


# Names that lead inside even if they are never looked up
_INTERNAL_HOSTS = frozenset({"localhost", "metadata", "instance-data"})
_INTERNAL_DOMAINS = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
    ".localdomain",
)
# Public by themselves, but they carry an IPv4 address that may not be
_IPV4_INSIDE = tuple(ipaddress.ip_network(n) for n in ("64:ff9b::/96", "2002::/16"))


def is_public_address(address: str) -> bool:
    """Whether an IP address is on the public internet. ValueError if it is not one."""
    ip = ipaddress.ip_address(address)
    return ip.is_global and not ip.is_multicast and not any(ip in net for net in _IPV4_INSIDE)


def validate_outbound_url(url: str | None) -> tuple[bool, str | None]:
    """Whether a URL that a customer configured may be contacted: (is_valid, reason).

    It has to be https, without credentials, and must not name an internal host. Where
    a public-looking name really leads is checked when connecting, by
    ``outbound_transport``.
    """
    if not url or not isinstance(url, str):
        return False, "The URL is empty"
    clean_url = url.strip()
    if len(clean_url) > 2048:
        return False, "The URL is longer than 2048 characters"
    try:
        parsed = urllib.parse.urlsplit(clean_url)
        port = parsed.port
    except ValueError as exc:
        return False, f"The URL is not valid: {exc}"

    allowed_schemes = (
        ("https", "http") if settings.DEBUG or settings.ALLOW_PRIVATE_URLS else ("https",)
    )
    if parsed.scheme.lower() not in allowed_schemes:
        return False, "The URL has to start with https://"
    if "@" in parsed.netloc:
        return False, "The URL must not contain a user name or password"
    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname or port == 0:
        return False, "The URL has no valid host and port"

    if settings.ALLOW_PRIVATE_URLS:
        return True, None
    internal = hostname in _INTERNAL_HOSTS or hostname.endswith(_INTERNAL_DOMAINS)
    with contextlib.suppress(ValueError):  # a name, not an address
        internal = internal or not is_public_address(hostname)
    if internal:
        return False, f"'{hostname}' is not a public address"
    return True, None


def validate_callback_url(url: str | None) -> tuple[bool, str | None]:
    """The same for review callbacks, which REVIEW_CALLBACK_ALLOWLIST can restrict further."""
    is_valid, reason = validate_outbound_url(url)
    allowed_entries = [
        entry.strip().lower()
        for entry in settings.REVIEW_CALLBACK_ALLOWLIST.split(",")
        if entry.strip()
    ]
    if not is_valid or not allowed_entries:
        return is_valid, reason
    hostname = (urllib.parse.urlsplit(str(url).strip()).hostname or "").rstrip(".").lower()
    if any(hostname == entry or hostname.endswith(f".{entry}") for entry in allowed_entries):
        return True, None
    return False, f"'{hostname}' is not in the allowed domains list"


class _PublicAddressesOnly(httpcore.AsyncNetworkBackend):
    """Opens connections to public addresses only.

    A name can lead to an internal address, and can change after it was checked. So the
    address is checked here, and exactly that address is connected to.
    """

    def __init__(self) -> None:
        self._backend = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109 - given by httpcore
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        loop = asyncio.get_running_loop()
        try:
            async with asyncio.timeout(timeout):
                found = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError) as exc:  # TimeoutError is an OSError
            raise httpcore.ConnectError(f"Could not find {host}") from exc
        addresses = list(dict.fromkeys(str(info[4][0]) for info in found))
        if not all(is_public_address(address) for address in addresses):
            raise httpcore.ConnectError(f"{host} is not a public address")
        problem: Exception = httpcore.ConnectError(f"Could not find {host}")
        for address in addresses[:3]:
            try:
                return await self._backend.connect_tcp(
                    address, port, timeout, local_address, socket_options
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                problem = exc
        raise problem

    async def connect_unix_socket(self, *args: Any, **kwargs: Any) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("Not a public address")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


@functools.cache
def _ssl_context() -> ssl.SSLContext:
    return httpx.create_ssl_context()


def outbound_transport() -> httpx.AsyncHTTPTransport | None:
    """For ``httpx.AsyncClient(transport=...)`` when a customer chose the address.

    None, which is httpx's own, where ALLOW_PRIVATE_URLS allows every address.
    """
    if settings.ALLOW_PRIVATE_URLS:
        return None
    transport = httpx.AsyncHTTPTransport(verify=_ssl_context())
    transport._pool = httpcore.AsyncConnectionPool(
        ssl_context=_ssl_context(), network_backend=_PublicAddressesOnly()
    )
    return transport


async def check_ip_allowlist(
    client_ip: str,
    workspace_id: uuid.UUID,
    scope: str,  # "api" | "dashboard" | "all"
    db: AsyncSession,
) -> dict[str, Any]:
    """Verify if client IP is permitted under the workspace IP allowlist policy."""
    now = datetime.now(UTC)  # expires_at is timezone-aware
    stmt = select(IpAllowlistEntry).where(
        IpAllowlistEntry.workspace_id == workspace_id,
        IpAllowlistEntry.is_enabled,
    )
    res = await db.execute(stmt)
    entries = res.scalars().all()

    # If no entries are configured for this workspace, allowlist is not enforced (open)
    if not entries:
        return {"allowed": True, "enforced": False, "client_ip": client_ip}

    # Filter applicable entries for the requested scope and non-expired
    valid_entries = [
        e
        for e in entries
        if (e.scope in ("all", scope)) and (e.expires_at is None or e.expires_at > now)
    ]

    if not valid_entries:
        return {"allowed": True, "enforced": False, "client_ip": client_ip}

    for entry in valid_entries:
        if ip_in_network(client_ip, entry.cidr_or_ip):
            return {
                "allowed": True,
                "enforced": True,
                "client_ip": client_ip,
                "matched_entry_id": str(entry.id),
                "matched_label": entry.label,
            }

    return {
        "allowed": False,
        "enforced": True,
        "client_ip": client_ip,
        "reason": f"Client IP {client_ip} is not in the authorized allowlist for this workspace",
    }


async def check_network_access_rules(
    client_ip: str,
    destination_agent_id: uuid.UUID | None,
    protocol: str,
    workspace_id: uuid.UUID,
    db: AsyncSession,
) -> dict[str, Any]:
    """Evaluate network-level CIDR and protocol access rules in priority order."""
    stmt = (
        select(NetworkAccessRule)
        .where(
            NetworkAccessRule.workspace_id == workspace_id,
            NetworkAccessRule.is_active,
        )
        .order_by(NetworkAccessRule.priority.asc())
    )
    res = await db.execute(stmt)
    rules = res.scalars().all()

    if not rules:
        return {"allowed": True, "reason": "no_network_rules_configured"}

    for rule in rules:
        # Check destination agent match (if rule specifies destination)
        if (
            rule.destination_agent_id
            and destination_agent_id
            and rule.destination_agent_id != destination_agent_id
        ):
            continue

        # Check protocol match
        if rule.protocol != "all" and rule.protocol.lower() != protocol.lower():
            continue

        # Check source CIDR
        if ip_in_network(client_ip, rule.source_cidr):
            if rule.action == "deny":
                return {
                    "allowed": False,
                    "matched_rule_id": str(rule.id),
                    "rule_name": rule.name,
                    "reason": f"Network access denied by rule '{rule.name}' for IP {client_ip}",
                }
            return {
                "allowed": True,
                "matched_rule_id": str(rule.id),
                "rule_name": rule.name,
            }

    return {"allowed": True, "reason": "default_allow"}
