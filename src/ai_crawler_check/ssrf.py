"""SSRF-safe URL validation helpers for ai-crawler-check."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class SsrfBlockedError(ValueError):
    """Raised when a target URL violates SSRF safety rules."""


_BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".home.arpa", ".lan")
_BLOCKED_HOSTS = {"localhost", "metadata.google.internal", "metadata", "instance-data"}


def is_private_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr.strip("[]"))
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.IPv4Network("100.64.0.0/10"))
    )


def validate_url(raw_url: str, *, allow_private: bool = False, resolve_dns: bool = True) -> str:
    s = (raw_url or "").strip()
    if not s:
        raise SsrfBlockedError("URL is required.")
    if "://" not in s:
        s = "https://" + s
    parsed = urlparse(s)
    if parsed.scheme not in ("http", "https"):
        raise SsrfBlockedError(f"Unsupported URL scheme '{parsed.scheme}'.")
    if parsed.username or parsed.password:
        raise SsrfBlockedError("Embedded URL credentials are not allowed.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SsrfBlockedError("URL is missing a hostname.")

    if not allow_private:
        if host in _BLOCKED_HOSTS or any(host.endswith(suf) for suf in _BLOCKED_SUFFIXES):
            raise SsrfBlockedError(f"Blocked internal hostname '{host}'. Pass --allow-private for local testing.")
        if is_private_ip(host):
            raise SsrfBlockedError(f"Blocked non-public IP '{host}'. Pass --allow-private for local testing.")
        if resolve_dns:
            try:
                infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
            except OSError:
                infos = []
            for info in infos:
                ip_str = info[4][0]
                if is_private_ip(ip_str):
                    raise SsrfBlockedError(f"Hostname '{host}' resolved to non-public IP '{ip_str}'.")
    return s
