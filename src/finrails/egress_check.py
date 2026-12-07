"""Refuses webhook URLs that could send data somewhere unsafe.

An agent tricked by text hidden in data could post customer records to an attacker.

Rules:
    - https only.
    - Host on the allowlist.
    - No internal IP addresses.

Limits:
    - The server does not call this: every tool that sends data out must.
    - Host names are not resolved, so production also needs a network control.
    - Whatever sends the request must also refuse redirects.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Collection
from urllib.parse import urlsplit

from finrails.authz import Denied


def _is_internal_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # Also catches shorthand forms such as "127.1" or "2130706433", which mean 127.0.0.1.
        try:
            ip = ipaddress.IPv4Address(socket.inet_aton(host))
        except OSError:
            return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    # Covers private, loopback, link-local (cloud metadata 169.254.169.254) and reserved ranges.
    return not ip.is_global


def check_webhook_url(url: str, allowed_hosts: Collection[str]) -> None:
    """Check one URL before data is sent to it.

    Raises:
        Denied: The URL breaks one of the module's rules.
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme != "https":
        raise Denied("webhook URL must use https")
    if _is_internal_ip(host):
        raise Denied("webhook to an internal address")
    # Hostnames are not resolved here: that would send a DNS query out of the machine.
    if host not in allowed_hosts:
        raise Denied("webhook host is not allowlisted")
