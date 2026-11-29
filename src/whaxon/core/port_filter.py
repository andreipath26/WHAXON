"""Port-level validation and isolation for tool adapters and runners."""
from __future__ import annotations

from collections.abc import Sequence
from urllib.parse import urlsplit


class PortIsolationViolation(ValueError):
    """Raised when an execution attempts to target ports outside the approved port tuple."""


def extract_target_port(target: str) -> int | None:
    """Extract explicit port from target URL or host:port specifier."""
    if not isinstance(target, str) or not target.strip():
        return None
    candidate = target.strip()
    if "://" in candidate or candidate.startswith("//"):
        try:
            parsed = urlsplit(candidate)
            if parsed.port is not None:
                return parsed.port
            if parsed.scheme == "https":
                return 443
            if parsed.scheme == "http":
                return 80
        except ValueError:
            return None
    elif ":" in candidate:
        parts = candidate.rsplit(":", 1)
        if len(parts) == 2 and parts[1].isdigit():
            port = int(parts[1])
            if 1 <= port <= 65535:
                return port
    return None


def extract_argv_ports(argv: Sequence[str]) -> list[int]:
    """Extract explicit ports specified in tool argv flags."""
    ports: list[int] = []
    i = 0
    argv_list = list(argv)
    n = len(argv_list)
    while i < n:
        arg = argv_list[i]
        lowered = arg.lower()
        if lowered in ("-p", "--port", "-port", "-s", "--rport", "-rport"):
            if i + 1 < n:
                val = argv_list[i + 1]
                ports.extend(_parse_port_list(val))
                i += 2
                continue
        elif lowered.startswith(("--port=", "-port=", "--rport=", "-rport=")):
            val = arg.split("=", 1)[1]
            ports.extend(_parse_port_list(val))
        elif lowered.startswith("-p") and len(arg) > 2 and (arg[2].isdigit() or arg[2] in "0123456789,-"):
            val = arg[2:]
            ports.extend(_parse_port_list(val))
        elif lowered.startswith(("-u", "--url", "-h", "--host")):
            val = ""
            if "=" in arg:
                val = arg.split("=", 1)[1]
            elif i + 1 < n:
                val = argv_list[i + 1]
            if val and ("://" in val or ":" in val):
                p = extract_target_port(val)
                if p is not None:
                    ports.append(p)
        i += 1
    return ports


def _parse_port_list(val: str) -> list[int]:
    """Parse comma-separated ports or port ranges."""
    val = val.strip().strip("'\"")
    if val == "-":
        return list(range(1, 65536))
    ports = []
    for part in val.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            sub = part.split("-", 1)
            if sub[0].isdigit() and sub[1].isdigit():
                start, end = int(sub[0]), int(sub[1])
                if 1 <= start <= end <= 65535:
                    if end - start > 1000:
                        ports.extend([start, end])
                    else:
                        ports.extend(range(start, end + 1))
        elif part.isdigit():
            port = int(part)
            if 1 <= port <= 65535:
                ports.append(port)
            else:
                raise PortIsolationViolation(f"invalid port number: {port}")
    return ports


def validate_execution_port_tuple(
    target: str,
    argv: Sequence[str] = (),
    *,
    allowed_ports: set[int] | Sequence[int] | None = None,
) -> int:
    """Enforce strict port-tuple validation and filtering for tool execution.

    Returns the resolved authorized port. Raises PortIsolationViolation on any mismatch.
    """
    target_port = extract_target_port(target)
    argv_ports = extract_argv_ports(argv)

    allowed_set = set(allowed_ports) if allowed_ports is not None else None

    if target_port is not None:
        if not 1 <= target_port <= 65535:
            raise PortIsolationViolation(f"target port {target_port} is out of valid range 1-65535")
        if allowed_set is not None and target_port not in allowed_set:
            raise PortIsolationViolation(
                f"target port {target_port} is not in approved ports {sorted(allowed_set)}"
            )
        for p in argv_ports:
            if p != target_port:
                raise PortIsolationViolation(
                    f"port-level isolation violation: tool argv specifies port {p} "
                    f"which does not match approved target port {target_port}"
                )
        return target_port

    if argv_ports:
        for p in argv_ports:
            if not 1 <= p <= 65535:
                raise PortIsolationViolation(f"argv port {p} is out of valid range 1-65535")
            if allowed_set is not None and p not in allowed_set:
                raise PortIsolationViolation(
                    f"tool argv port {p} is not in approved ports {sorted(allowed_set)}"
                )
        return argv_ports[0]

    if allowed_set:
        return next(iter(sorted(allowed_set)))

    if not target_port and not argv_ports:
        raise PortIsolationViolation(
            "explicit target port or approved allowed_ports required for network isolation"
        )

    return 1
