"""Canonical target identity parsing shared by authorization boundaries.

The parser deliberately accepts only unambiguous host/IP inputs and HTTP(S)
URLs. It returns a canonical host identity so authorization, DNS pinning, and
downstream transports compare the same name.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_INVALID_HOST_CHARS = frozenset("/?#@%[]")


def _canonical_hostname(value: str) -> str:
    if not value or value != value.strip() or len(value) > 1024:
        return ""
    if any(ord(char) < 33 or ord(char) == 127 for char in value):
        return ""
    if chr(92) in value or any(char in _INVALID_HOST_CHARS for char in value):
        return ""
    # Permit one DNS absolute-name dot; reject repeated trailing dots.
    if value.endswith(".."):
        return ""
    value = value[:-1] if value.endswith(".") else value
    try:
        ascii_host = value.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return ""
    if not ascii_host or len(ascii_host) > 253:
        return ""
    labels = ascii_host.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels):
        return ""
    # URL stacks interpret legacy numeric host spellings (e.g. 2130706433,
    # 0177.0.0.1, 0x7f000001) as IPv4 addresses. Never authorize them as DNS.
    if labels[-1].isdigit():
        return ""
    if all(re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)", label) for label in labels):
        return ""
    if len(labels) <= 4 and all(
        re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|0[0-9]+|[0-9]+)", label)
        for label in labels
    ):
        return ""
    return ascii_host


def normalize_dns_name(raw: object) -> str:
    """Canonicalize a DNS query name, including service labels such as _dmarc."""
    if not isinstance(raw, str) or not raw or raw != raw.strip():
        return ""
    if any(char.isspace() or ord(char) < 33 or ord(char) == 127 for char in raw):
        return ""
    if any(char in raw for char in "/?#@:%[]") or chr(92) in raw:
        return ""
    if raw.endswith(".."):
        return ""
    value = raw[:-1] if raw.endswith(".") else raw
    labels = value.split(".")
    if not labels or len(value) > 1024:
        return ""
    canonical: list[str] = []
    for label in labels:
        if label.startswith("_"):
            service = label[1:].lower()
            if not service or len(service) > 63 or not _LABEL.fullmatch(service):
                return ""
            canonical.append("_" + service)
            continue
        try:
            encoded = label.encode("idna").decode("ascii").lower()
        except (UnicodeError, ValueError):
            return ""
        if not _LABEL.fullmatch(encoded):
            return ""
        canonical.append(encoded)
    name = ".".join(canonical)
    if len(name) > 253 or not canonical[-1] or canonical[-1].isdigit():
        return ""
    return name


def _canonical_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
    return mapped.compressed if mapped is not None else address.compressed


def normalize_target(raw: object) -> tuple[str, str]:
    """Return canonical (host, kind): kind is host, ip, or url.

    Ports are syntax-checked but intentionally omitted from target identity:
    scope authorization binds to the host, while provider policy binds ports.
    """
    if not isinstance(raw, str) or not raw or raw != raw.strip():
        return "", "host"
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in raw):
        return "", "host"
    if chr(92) in raw:
        return "", "host"

    if "://" in raw:
        try:
            parsed = urlsplit(raw)
            if parsed.scheme.lower() not in {"http", "https"}:
                return "", "url"
            if (
                not parsed.netloc
                or parsed.username is not None
                or parsed.password is not None
                or parsed.fragment
            ):
                return "", "url"
            port = parsed.port
            if port is not None and not 1 <= port <= 65535:
                return "", "url"
            host = parsed.hostname or ""
            if "%" in host:
                return "", "url"
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                host = _canonical_hostname(host)
                return (host, "url") if host else ("", "url")
            return _canonical_ip(address), "url"
        except (ValueError, UnicodeError):
            return "", "url"

    candidate = raw
    # Accept bracketed IPv6 literals, optionally with a numeric port.
    if candidate.startswith("["):
        close = candidate.find("]")
        if close < 0:
            return "", "host"
        literal = candidate[1:close]
        remainder = candidate[close + 1:]
        if remainder and (not remainder.startswith(":") or not remainder[1:].isdigit()):
            return "", "host"
        if remainder and not 1 <= int(remainder[1:]) <= 65535:
            return "", "host"
        try:
            address = ipaddress.ip_address(literal)
            if address.version != 6 or "%" in literal:
                return "", "host"
            return _canonical_ip(address), "ip"
        except ValueError:
            return "", "host"

    # IP literals are canonicalized before host/port parsing, including IPv6.
    if "%" in candidate:
        return "", "host"
    try:
        address = ipaddress.ip_address(candidate)
        return _canonical_ip(address), "ip"
    except ValueError:
        pass

    # A hostname may include one explicit port. Reject empty, malformed, or
    # out-of-range ports instead of silently dropping them.
    host_candidate = candidate
    if candidate.count(":") == 1:
        host_candidate, port_text = candidate.rsplit(":", 1)
        if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
            return "", "host"
    elif ":" in candidate:
        return "", "host"

    try:
        address = ipaddress.ip_address(host_candidate)
        return _canonical_ip(address), "ip"
    except ValueError:
        pass

    host = _canonical_hostname(host_candidate)
    return (host, "host") if host else ("", "host")
