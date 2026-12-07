"""
Safety gate.

lockwatch refuses to run at all unless the operator explicitly confirms
authorization, and it refuses to point itself at a target that does not
look like a private/lab network address unless that check is explicitly
bypassed (for the rare case of an authorized external lab/CTF box).

This is a speed bump, not a substitute for having real, written
authorization to test the target. It exists so the tool cannot be
pointed at an arbitrary public login page by accident or by a user who
has not read the README.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlparse


class AuthorizationError(Exception):
    """Raised when the operator has not confirmed authorization to test."""


class UnsafeTargetError(Exception):
    """Raised when the target does not look like an authorized lab host."""


@dataclass
class SafetyCheckResult:
    host: str
    resolved_ip: str | None
    is_private_or_loopback: bool


def _resolve_host(host: str) -> str | None:
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None


def is_private_or_loopback(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def check_target_is_lab_like(url: str) -> SafetyCheckResult:
    """
    Resolve the target host and report whether it looks like a private /
    loopback / link-local address (i.e. a lab network, localhost, or a
    container/VM on an isolated network). Raises nothing by itself -
    the caller decides what to do with the result.
    """
    parsed = urlparse(url)
    host = parsed.hostname or ""
    # Literal IP in the URL
    try:
        ipaddress.ip_address(host)
        resolved = host
    except ValueError:
        resolved = _resolve_host(host)

    private = is_private_or_loopback(resolved) if resolved else False
    return SafetyCheckResult(host=host, resolved_ip=resolved, is_private_or_loopback=private)


def enforce_authorization(confirmed: bool) -> None:
    if not confirmed:
        raise AuthorizationError(
            "Refusing to run: you must pass --i-have-authorization to confirm "
            "you own this target or have explicit written permission to test it "
            "(e.g. a self-hosted DVWA/WebGoat/bWAPP lab instance)."
        )


def enforce_lab_like_target(url: str, allow_public: bool) -> SafetyCheckResult:
    result = check_target_is_lab_like(url)
    if not result.is_private_or_loopback and not allow_public:
        raise UnsafeTargetError(
            f"Target host '{result.host}' (resolved: {result.resolved_ip}) does not "
            "look like a private/loopback lab address. lockwatch is built for "
            "self-hosted lab targets (DVWA, WebGoat, bWAPP, etc.). If this really "
            "is an authorized lab/CTF target on a public address, re-run with "
            "--allow-public-target to confirm that explicitly."
        )
    return result
