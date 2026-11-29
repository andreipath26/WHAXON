"""Broker-owned signed capabilities for provider egress.

The signer must run in the isolated broker process and load a key that the
WHAXON caller UID cannot read. This module alone does not establish egress
isolation; callers must submit capabilities to a broker that rechecks current
workflow state and scope at the socket boundary.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import stat
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit

_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"})
_TOKEN_VERSION = "whaxon.provider-egress-capability.v1"


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    if not isinstance(value, str) or not value or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("malformed provider capability encoding")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError) as exc:
        raise ValueError("malformed provider capability encoding") from exc


def _canonical_origin(origin: str, *, allow_loopback_http: bool = False) -> str:
    if not isinstance(origin, str) or not origin or origin != origin.strip():
        raise ValueError("provider origin is required")
    try:
        parsed = urlsplit(origin)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("provider origin is malformed") from exc
    if (
        parsed.scheme not in {"https", "http"}
        or not hostname
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or parsed.netloc.endswith(":")
        or port == 0
    ):
        raise ValueError("provider origin must be an absolute origin")
    if parsed.scheme == "http":
        if not allow_loopback_http:
            raise ValueError("provider origin must use HTTPS")
        try:
            is_loopback = ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            is_loopback = hostname.casefold() == "localhost"
        if not is_loopback:
            raise ValueError("plain HTTP provider origins must be loopback")
    host = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    default_port = (parsed.scheme == "https" and port == 443) or (
        parsed.scheme == "http" and port == 80
    )
    return f"{parsed.scheme}://{host}" + (f":{port}" if port and not default_port else "")


@dataclass(frozen=True)
class ProviderCapabilityClaims:
    """Immutable request envelope signed by the broker, never by a model."""

    issuer: str
    audience: str
    plan_id: str
    plan_digest: str
    task_id: str
    attempt_id: str
    approval_id: str
    provider_id: str
    provider_version: str
    manifest_fingerprint: str
    target: str
    target_digest: str
    request_digest: str
    scope_digest: str
    origin: str
    method: str
    path: str
    port: int
    protocol: str
    issued_at: int
    expires_at: int
    nonce: str
    auth_epoch: int = 1
    request_budget: int = 1
    version: str = _TOKEN_VERSION

    def validate(self, *, allow_loopback_http: bool = False) -> None:
        for name in (
            "issuer", "audience", "plan_id", "task_id", "attempt_id",
            "approval_id", "provider_id", "provider_version",
            "manifest_fingerprint", "target", "path", "protocol", "nonce",
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value or value != value.strip():
                raise ValueError(f"provider capability {name} is invalid")
        for name in ("plan_digest", "target_digest", "request_digest", "scope_digest"):
            if not isinstance(getattr(self, name), str) or not _SHA256_HEX.fullmatch(
                getattr(self, name)
            ):
                raise ValueError(f"provider capability {name} must be lowercase SHA-256")
        if self.version != _TOKEN_VERSION:
            raise ValueError("unsupported provider capability version")
        if (
            isinstance(self.auth_epoch, bool)
            or not isinstance(self.auth_epoch, int)
            or self.auth_epoch < 1
        ):
            raise ValueError("provider capability auth_epoch must be a positive integer")
        if self.origin != _canonical_origin(
            self.origin, allow_loopback_http=allow_loopback_http,
        ):
            raise ValueError("provider capability origin is not canonical")
        if not isinstance(self.method, str) or self.method.upper() not in _ALLOWED_METHODS:
            raise ValueError("provider capability method is not allowed")
        if self.method != self.method.upper():
            raise ValueError("provider capability method must be uppercase")
        if (
            isinstance(self.port, bool) or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError("provider capability port is invalid")
        if self.protocol not in {"https", "http"}:
            raise ValueError("provider capability protocol is invalid")
        if type(self.request_budget) is not int or self.request_budget != 1:
            raise ValueError("provider capability request budget must be exactly one")
        parsed = urlsplit(self.origin)
        if parsed.scheme != self.protocol or (parsed.port or (
            443 if self.protocol == "https" else 80
        )) != self.port:
            raise ValueError("provider capability origin and port do not match")
        if (
            isinstance(self.issued_at, bool) or not isinstance(self.issued_at, int)
            or isinstance(self.expires_at, bool) or not isinstance(self.expires_at, int)
            or self.expires_at <= self.issued_at
            or self.expires_at - self.issued_at > 60
        ):
            raise ValueError("provider capability lifetime must be at most 60 seconds")
        if (
            isinstance(self.request_budget, bool)
            or not isinstance(self.request_budget, int)
            or self.request_budget != 1
        ):
            raise ValueError("provider capability must authorize exactly one request")
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", self.nonce):
            raise ValueError("provider capability nonce is malformed")
        if not self.path.startswith("/") or "\r" in self.path or "\n" in self.path:
            raise ValueError("provider capability path must be an absolute request path")


class SqliteCapabilityNonceStore:
    """Persistent one-use nonce consumer; SQLite errors fail closed."""

    def __init__(
        self, database_path: str | os.PathLike[str], *, retention_ttl_seconds: int = 86400,
    ) -> None:
        self.path = Path(database_path)
        self.retention_ttl_seconds = retention_ttl_seconds

    def prune_stale_request_uses(
        self, retention_ttl_seconds: int | None = None, now: int | None = None,
    ) -> int:
        """Prune expired request-uses whose parent authorization window has closed."""
        current = int(time.time()) if now is None else now
        ttl = self.retention_ttl_seconds if retention_ttl_seconds is None else retention_ttl_seconds
        cutoff = current - ttl
        connection = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        try:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS provider_attempt_request_uses "
                "(attempt_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)"
            )
            cursor = connection.execute(
                "DELETE FROM provider_attempt_request_uses WHERE expires_at<=?", (cutoff,),
            )
            return cursor.rowcount
        except sqlite3.Error:
            return 0
        finally:
            connection.close()

    def consume(
        self, nonce: str, expires_at: int, *, now: int | None = None,
        attempt_id: str | None = None, request_budget: int = 1,
    ) -> bool:
        current = int(time.time()) if now is None else now
        if not isinstance(current, int) or current >= expires_at:
            return False
        connection = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        try:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS provider_capability_nonces "
                "(nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS provider_attempt_request_uses "
                "(attempt_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)"
            )
            if attempt_id is not None and (
                not isinstance(attempt_id, str) or not attempt_id or request_budget != 1
            ):
                return False
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "DELETE FROM provider_capability_nonces WHERE expires_at<=?", (current,),
            )
            connection.execute(
                "DELETE FROM provider_attempt_request_uses WHERE expires_at<=?",
                (current - self.retention_ttl_seconds,),
            )
            # Attempt-use rows outlive short-lived capabilities. Expiring a
            # token must not reset the aggregate one-request budget while its
            # workflow attempt remains active.

            if attempt_id is not None:
                connection.execute(
                    "INSERT INTO provider_attempt_request_uses(attempt_id,expires_at) VALUES (?,?)",
                    (attempt_id, expires_at),
                )
            connection.execute(
                "INSERT INTO provider_capability_nonces(nonce,expires_at) VALUES (?,?)",
                (nonce, expires_at),
            )
            connection.execute("COMMIT")
            return True
        except sqlite3.IntegrityError:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            return False
        except sqlite3.Error:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            return False
        finally:
            connection.close()


class ProviderCapabilityAuthority:
    """HMAC issuer/verifier owned by the broker process only.

    Construct this in the broker, never in the WHAXON client. The key file
    must be owned by the broker UID and inaccessible to group/other users.
    """

    def __init__(self, key: bytes, *, issuer: str, audience: str) -> None:
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("broker capability key must contain at least 256 bits")
        if not isinstance(issuer, str) or not issuer.strip():
            raise ValueError("broker issuer is required")
        if not isinstance(audience, str) or not audience.strip():
            raise ValueError("broker audience is required")
        self._key = key
        self.issuer = issuer
        self.audience = audience

    @classmethod
    def from_key_file(
        cls, path: str | os.PathLike[str], *, broker_uid: int,
        issuer: str, audience: str,
    ) -> ProviderCapabilityAuthority:
        key_path = Path(path)
        info = key_path.stat()
        if info.st_uid != broker_uid or stat.S_IMODE(info.st_mode) & 0o077:
            raise PermissionError("broker key must be broker-owned and mode 0600")
        key = key_path.read_bytes()
        return cls(key, issuer=issuer, audience=audience)

    def issue(
        self, claims: ProviderCapabilityClaims, *, allow_loopback_http: bool = False,
    ) -> str:
        claims.validate(allow_loopback_http=allow_loopback_http)
        if claims.issuer != self.issuer or claims.audience != self.audience:
            raise ValueError("provider capability issuer/audience mismatch")
        payload = json.dumps(
            asdict(claims), sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
        payload_segment = _b64encode(payload)
        signature = hmac.new(
            self._key, payload_segment.encode("ascii"), hashlib.sha256,
        ).digest()
        return f"{payload_segment}.{_b64encode(signature)}"

    def verify(
        self, token: str, *, expected: ProviderCapabilityClaims,
        nonce_store: SqliteCapabilityNonceStore,
        revalidate: Callable[[ProviderCapabilityClaims], bool],
        now: int | None = None,
        allow_loopback_http: bool = False,
    ) -> ProviderCapabilityClaims:
        if not isinstance(token, str) or token.count(".") != 1:
            raise ValueError("malformed provider capability")
        payload_segment, signature_segment = token.split(".", 1)
        supplied_signature = _b64decode(signature_segment)
        expected_signature = hmac.new(
            self._key, payload_segment.encode("ascii"), hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(supplied_signature, expected_signature):
            raise ValueError("provider capability signature is invalid")
        try:
            value = json.loads(_b64decode(payload_segment))
            claims = ProviderCapabilityClaims(**value)
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError("provider capability claims are malformed") from exc
        claims.validate(allow_loopback_http=allow_loopback_http)
        if claims.issuer != self.issuer or claims.audience != self.audience:
            raise ValueError("provider capability issuer/audience mismatch")
        current = int(time.time()) if now is None else now
        if current < claims.issued_at or current >= claims.expires_at:
            raise ValueError("provider capability is expired or not yet valid")
        if not isinstance(expected, ProviderCapabilityClaims):
            raise TypeError("expected binding must be ProviderCapabilityClaims")
        if claims != expected:
            raise ValueError("provider capability does not match complete expected binding")
        if not callable(revalidate) or revalidate(claims) is not True:
            raise PermissionError("provider capability authorization is no longer valid")
        if not nonce_store.consume(
            claims.nonce, claims.expires_at, now=current,
            attempt_id=claims.attempt_id, request_budget=claims.request_budget,
        ):
            raise PermissionError("provider capability nonce was already used")
        return claims


def create_provider_capability_nonce() -> str:
    """Return a cryptographically random nonce suitable for one request."""
    return _b64encode(secrets.token_bytes(32))


# Backward-compatible spelling used by early capability callers.
ProviderAuthorizationClaims = ProviderCapabilityClaims


PROVIDER_BROKER_SOCKET = "/run/whaxon-egress/provider.sock"


@dataclass(frozen=True)
class ProviderAuthorizationContext:
    """Runtime-only identifiers; broker derives authorization from its trusted Core IPC."""

    plan_id: str
    task_id: str
    attempt_id: str

    def __post_init__(self) -> None:
        for name in ("plan_id", "task_id", "attempt_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value or value != value.strip():
                raise ValueError(f"provider runtime {name} is invalid")


def provider_request_fingerprint(url: str, method: str, headers: dict[str, str], body: bytes) -> str:
    """Bind exact provider request bytes and headers into the authorization claims."""
    if not isinstance(url, str) or not isinstance(method, str) or not isinstance(headers, dict):
        raise TypeError("provider request fingerprint inputs are malformed")
    normalized = []
    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise TypeError("provider request headers must be strings")
        if "\r" in name or "\n" in name or "\r" in value or "\n" in value:
            raise ValueError("provider request headers contain line breaks")
        normalized.append((name.casefold(), value))
    normalized.sort()
    payload = json.dumps(
        {"url": url, "method": method.upper(), "headers": normalized,
         "body_sha256": hashlib.sha256(body).hexdigest()},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
