"""Unix-socket provider egress broker.

Provider clients submit signed, one-request capabilities to this process. Only
this process opens the upstream socket. The broker has no grant endpoint: an
authorization-aware caller must mint the capability after persisted workflow
authorization and dispatch-start revalidation.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import struct
import threading
import time
from collections.abc import Callable, Sequence
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, cast
from urllib.parse import urlsplit

from .provider_authorization import (
    PROVIDER_BROKER_SOCKET,
    ProviderAuthorizationContext,
    ProviderCapabilityAuthority,
    ProviderCapabilityClaims,
    SqliteCapabilityNonceStore,
    provider_request_fingerprint,
)


class ProviderEgressDenied(PermissionError):
    """The broker refused a request before opening an upstream socket."""


ResolvedAddress = tuple[int, tuple[Any, ...]]


def _resolve_public(
    host: str, port: int, *, allow_loopback: bool = False,
) -> list[ResolvedAddress]:
    """Resolve once, reject mixed/private answers, and return pinned socket addrs."""
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    addresses: list[ResolvedAddress] = []
    if literal is not None:
        sockaddr = (
            (str(literal), port, 0, 0) if literal.version == 6
            else (str(literal), port)
        )
        addresses.append((
            int(socket.AF_INET6 if literal.version == 6 else socket.AF_INET),
            sockaddr,
        ))
    else:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ProviderEgressDenied("provider DNS resolution failed") from exc
        addresses.extend(
            (int(family), cast(tuple[Any, ...], sockaddr))
            for family, _kind, _proto, _canon, sockaddr in infos
        )
    if not addresses:
        raise ProviderEgressDenied("provider DNS returned no addresses")
    for _family, sockaddr in addresses:
        ip = ipaddress.ip_address(sockaddr[0])
        if allow_loopback:
            if not ip.is_loopback:
                raise ProviderEgressDenied(
                    "loopback HTTP provider host resolved outside loopback"
                )
        elif not ip.is_global:
            raise ProviderEgressDenied("provider destination resolved to a non-public address")
    # Deduplicate while preserving resolver preference.
    seen = set()
    unique: list[ResolvedAddress] = []
    for family, sockaddr in addresses:
        key = (family, sockaddr)
        if key not in seen:
            seen.add(key)
            unique.append((family, sockaddr))
    return unique


def _pinned_request(
    claims: ProviderCapabilityClaims, headers: dict[str, str], body: bytes,
    timeout: float, *, allow_loopback_http: bool = False,
    before_connect: Callable[[], bool] | None = None,
    on_socket_created: Callable[[socket.socket], None] | None = None,
    on_socket_closed: Callable[[socket.socket], None] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urlsplit(claims.origin + claims.path)
    host = parsed.hostname
    if not host:
        raise ProviderEgressDenied("provider origin has no host")
    start_time = time.monotonic()
    total_deadline = start_time + timeout
    addresses = _resolve_public(host, claims.port,
                                allow_loopback=allow_loopback_http and claims.protocol == "http")
    last_error: OSError | ssl.SSLError | http.client.HTTPException | None = None
    for family, sockaddr in addresses:
        rem_time = total_deadline - time.monotonic()
        if rem_time <= 0:
            raise ProviderEgressDenied("provider request exceeded wall-clock deadline before connect")
        if before_connect is not None and before_connect() is not True:
            raise ProviderEgressDenied("provider authorization changed before connect")
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(max(0.1, rem_time))
        if on_socket_created is not None:
            on_socket_created(sock)
        request_started = False
        try:
            if before_connect is not None and before_connect() is not True:
                raise ProviderEgressDenied("provider authorization changed at connect boundary")
            sock.connect(sockaddr)
            if claims.protocol == "https":
                context = ssl.create_default_context()
                sock = context.wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPConnection(host, claims.port, timeout=max(0.1, total_deadline - time.monotonic()))
            conn.sock = sock
            path = claims.path
            conn.putrequest(claims.method, path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", host if claims.port in (80, 443) else f"{host}:{claims.port}")
            for name, value in headers.items():
                lowered = name.casefold()
                if lowered in {"host", "connection", "proxy-authorization", "proxy-connection",
                               "transfer-encoding", "content-length"}:
                    continue
                conn.putheader(name, value)
            conn.putheader("Content-Length", str(len(body)))
            # This is the request-effect linearization point: no HTTP headers
            # or prompt bytes are written until Core rechecks persisted
            # approval/scope after TCP connect and TLS setup.
            if before_connect is not None and before_connect() is not True:
                raise ProviderEgressDenied(
                    "provider authorization changed before request bytes were sent"
                )
            # A partial write may already have reached the provider. Never
            # retry on another address after beginning the HTTP request.
            request_started = True
            conn.endheaders(body if body else None)
            response = conn.getresponse()
            max_response_bytes = 16 * 1024 * 1024
            chunks = []
            received_bytes = 0
            chunk_size = 64 * 1024
            while True:
                rem = total_deadline - time.monotonic()
                if rem <= 0:
                    raise ProviderEgressDenied("provider response exceeded wall-clock deadline")
                sock.settimeout(max(0.1, rem))
                chunk = response.read(min(chunk_size, max_response_bytes - received_bytes + 1))
                if not chunk:
                    break
                received_bytes += len(chunk)
                if received_bytes > max_response_bytes:
                    raise ProviderEgressDenied("provider response exceeds broker limit")
                chunks.append(chunk)
            data = b"".join(chunks)
            result_headers = {k: v for k, v in response.getheaders()}
            status = response.status
            if before_connect is not None and before_connect() is not True:
                raise ProviderEgressDenied("provider authorization changed before response delivery")
            conn.close()
            return status, result_headers, data
        except ProviderEgressDenied:
            try:
                sock.close()
            except OSError:
                pass
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            last_error = exc
            try:
                sock.close()
            except OSError:
                pass
            if request_started:
                raise ProviderEgressDenied(
                    "provider request failed after transmission began; retry denied"
                ) from exc
        finally:
            if on_socket_closed is not None:
                on_socket_closed(sock)
    raise ProviderEgressDenied("provider connection failed") from last_error


class _BrokerServer(ThreadingHTTPServer):
    address_family = socket.AF_UNIX
    allow_reuse_address = False
    daemon_threads = True

    def __init__(self, server_address, RequestHandlerClass, allowed_client_uids, max_concurrency: int = 64):
        if not hasattr(socket, "SO_PEERCRED"):
            raise RuntimeError("provider broker requires Unix peer credential support")
        self.server_bind_address = server_address
        self.allowed_client_uids = frozenset(allowed_client_uids)
        self.semaphore = threading.Semaphore(max_concurrency)
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request, client_address):
        if not self.semaphore.acquire(blocking=False):
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.semaphore.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.semaphore.release()

    def get_request(self):
        connection, address = super().get_request()
        try:
            raw = connection.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"),
            )
            _pid, uid, _gid = struct.unpack("3i", raw)
            if uid not in self.allowed_client_uids:
                raise PermissionError("provider broker peer UID is not authorized")
            return connection, address
        except Exception:
            connection.close()
            raise

    def server_bind(self):
        self.socket = socket.socket(self.address_family, self.socket_type)
        self.server_address = self.server_bind_address
        self.socket.bind(self.server_address)
        self.server_activate()


class ProviderEgressBroker:
    """Authenticated Unix-domain HTTP broker that owns upstream sockets."""

    _instances: list[ProviderEgressBroker] = []

    def __init__(
        self,
        socket_path: str,
        *,
        authority: ProviderCapabilityAuthority,
        nonce_store: SqliteCapabilityNonceStore,
        revalidate: Callable[[ProviderCapabilityClaims], bool],
        grant_resolver: Callable[..., ProviderCapabilityClaims],
        allow_loopback_http: bool = False,
        allowed_client_uids: set[int] | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.socket_path = socket_path
        self.authority = authority
        self.nonce_store = nonce_store
        self.revalidate = revalidate
        if not callable(grant_resolver):
            raise TypeError("trusted Core grant resolver is required")
        self.grant_resolver = grant_resolver
        self.allow_loopback_http = allow_loopback_http
        if allowed_client_uids is None:
            import os
            allowed_client_uids = {os.geteuid()}
        if not allowed_client_uids or any(
            isinstance(uid, bool) or not isinstance(uid, int) or uid < 0
            for uid in allowed_client_uids
        ):
            raise ValueError("provider broker requires explicit non-negative client UIDs")
        self.allowed_client_uids = frozenset(allowed_client_uids)
        self.timeout = timeout
        self._server: _BrokerServer | None = None
        self._active_sockets: dict[str, set[socket.socket]] = {}
        self._lock = threading.Lock()
        type(self)._instances.append(self)

    def register_socket(self, keys: Sequence[str] | str, sock: socket.socket) -> None:
        key_list = [keys] if isinstance(keys, str) else list(keys)
        with self._lock:
            for k in key_list:
                if k:
                    self._active_sockets.setdefault(k, set()).add(sock)

    def unregister_socket(self, keys: Sequence[str] | str, sock: socket.socket) -> None:
        key_list = [keys] if isinstance(keys, str) else list(keys)
        with self._lock:
            for k in key_list:
                sockets = self._active_sockets.get(k)
                if sockets is not None:
                    sockets.discard(sock)
                    if not sockets:
                        self._active_sockets.pop(k, None)

    def terminate_connections(self, key: str) -> int:
        """Immediately and forcibly close all active upstream sockets for a key (plan, approval, task)."""
        with self._lock:
            sockets = list(self._active_sockets.pop(key, set()))
            for other_key, sock_set in list(self._active_sockets.items()):
                for s in sockets:
                    sock_set.discard(s)
                if not sock_set:
                    self._active_sockets.pop(other_key, None)
        closed = 0
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
            closed += 1
        return closed

    @classmethod
    def terminate_all_connections(cls, key: str) -> int:
        """Terminate connections across all active broker instances."""
        total = 0
        for instance in list(cls._instances):
            try:
                total += instance.terminate_connections(key)
            except Exception:
                pass
        return total

    def _handle(self, payload: dict) -> tuple[int, dict[str, str], bytes]:
        if not isinstance(payload, dict):
            raise ProviderEgressDenied("malformed broker request")
        plan_id = payload.get("plan_id")
        task_id = payload.get("task_id")
        attempt_id = payload.get("attempt_id")
        url = payload.get("url")
        method = payload.get("method")
        headers = payload.get("headers", {})
        encoded_body = payload.get("body", "")
        if not all(isinstance(value, str) and value for value in (plan_id, task_id, attempt_id, url)):
            raise ProviderEgressDenied("broker workflow identity or URL is missing")
        plan_id, task_id, attempt_id, url = cast(
            tuple[str, str, str, str], (plan_id, task_id, attempt_id, url),
        )
        if not isinstance(headers, dict) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in headers.items()
        ):
            raise ProviderEgressDenied("provider headers are malformed")
        if not isinstance(method, str) or not isinstance(encoded_body, str):
            raise ProviderEgressDenied("broker request is malformed")
        try:
            body = bytes.fromhex(encoded_body)
            parsed = urlsplit(url)
            host = parsed.hostname
            if (
                not host or parsed.username is not None
                or parsed.password is not None or parsed.fragment
            ):
                raise ProviderEgressDenied("provider URL is invalid")
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            origin_host = f"[{host}]" if ":" in host else host
            origin = f"{parsed.scheme}://{origin_host}" + (
                f":{port}" if port != (443 if parsed.scheme == "https" else 80) else ""
            )
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
        except (ValueError, TypeError) as exc:
            raise ProviderEgressDenied("provider URL is malformed") from exc
        request_digest = provider_request_fingerprint(url, method, headers, body)
        claims = self.grant_resolver(
            plan_id, task_id, attempt_id, url, method, headers, body,
            self.authority.issuer, self.authority.audience,
        )
        if not isinstance(claims, ProviderCapabilityClaims):
            raise ProviderEgressDenied("Core did not return a typed provider grant")
        if (claims.plan_id != plan_id or claims.task_id != task_id
                or claims.attempt_id != attempt_id or claims.origin != origin
                or claims.method != method or claims.path != path
                or claims.port != port or claims.protocol != parsed.scheme
                or claims.request_digest != request_digest):
            raise ProviderEgressDenied("provider request differs from persisted Core binding")
        token = self.authority.issue(
            claims, allow_loopback_http=self.allow_loopback_http,
        )
        claims = self.authority.verify(
            token, expected=claims, nonce_store=self.nonce_store,
            revalidate=self.revalidate,
            allow_loopback_http=self.allow_loopback_http,
        )
        if claims.protocol == "http":
            try:
                loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback = host.casefold() == "localhost"
            if not self.allow_loopback_http or not loopback:
                raise ProviderEgressDenied("HTTP is restricted to explicit loopback")
        sock_keys = [claims.plan_id, claims.approval_id, claims.task_id]
        status, response_headers, response_body = _pinned_request(
            claims, {str(k): str(v) for k, v in headers.items()}, body, self.timeout,
            allow_loopback_http=self.allow_loopback_http,
            before_connect=lambda: self.revalidate(claims) is True,
            on_socket_created=lambda s: self.register_socket(sock_keys, s),
            on_socket_closed=lambda s: self.unregister_socket(sock_keys, s),
        )
        return status, response_headers, response_body

    def serve_forever(self) -> None:
        import os
        try:
            os.unlink(self.socket_path)
        except FileNotFoundError:
            pass
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                if self.path in {"/v1/terminate", "/v1/revoke"}:
                    try:
                        size = int(self.headers.get("Content-Length", "0"))
                        payload = json.loads(self.rfile.read(size)) if size > 0 else {}
                        keys = []
                        for field in ("plan_id", "approval_id", "task_id", "epoch_id", "key"):
                            val = payload.get(field)
                            if val and isinstance(val, str):
                                keys.append(val)
                        closed = 0
                        for k in keys:
                            closed += owner.terminate_connections(k)
                        body = json.dumps({"status": "terminated", "closed_sockets": closed}).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    except Exception as exc:
                        body = json.dumps({"error": str(exc)}).encode("utf-8")
                        self.send_response(500)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return

                if self.path != "/v1/forward":
                    self.send_error(404)
                    return
                try:
                    size = int(self.headers.get("Content-Length", "0"))
                    if size <= 0 or size > 20 * 1024 * 1024:
                        raise ProviderEgressDenied("broker request size is invalid")
                    payload = json.loads(self.rfile.read(size))
                    status, headers, body = owner._handle(payload)
                    self.send_response(status)
                    for name, value in headers.items():
                        if name.casefold() not in {"connection", "transfer-encoding",
                                                   "content-length", "set-cookie"}:
                            self.send_header(name, value)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (ProviderEgressDenied, PermissionError, ValueError, OSError) as exc:
                    body = json.dumps({"error": str(exc)}).encode("utf-8")
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, _format, *_args):
                return

        server = _BrokerServer(
            self.socket_path, Handler, self.allowed_client_uids,
        )
        self._server = server
        os.chmod(self.socket_path, 0o660)
        server.serve_forever()

    def shutdown(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()


class ProviderBrokerClient:
    """Client that sends provider payloads only to the deployment-pinned broker."""

    def __init__(self, socket_path: str = PROVIDER_BROKER_SOCKET, *,
                 expected_broker_uid: int | None = None, timeout: float = 60.0) -> None:
        self.socket_path = socket_path
        self.expected_broker_uid = expected_broker_uid
        self.timeout = timeout

    def open(self, request, *, authorization_context: ProviderAuthorizationContext):
        import urllib.error
        from io import BytesIO
        from urllib.response import addinfourl

        from .provider_authorization_ipc import BROKER_UID_FILE, _peer_uid, _read_uid

        expected_uid = (
            _read_uid(BROKER_UID_FILE)
            if self.expected_broker_uid is None else self.expected_broker_uid
        )
        body = request.data or b""
        payload = json.dumps({
            "plan_id": authorization_context.plan_id,
            "task_id": authorization_context.task_id,
            "attempt_id": authorization_context.attempt_id,
            "url": request.full_url,
            "method": request.get_method(),
            "headers": dict(request.header_items()),
            "body": body.hex(),
        }).encode("utf-8")
        conn = http.client.HTTPConnection("localhost", timeout=self.timeout)
        conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.sock.settimeout(self.timeout)
        try:
            deadline = time.monotonic() + min(self.timeout, 5.0)
            while True:
                try:
                    conn.sock.connect(self.socket_path)
                    break
                except (ConnectionRefusedError, FileNotFoundError):
                    if time.monotonic() >= deadline:
                        raise
                    conn.sock.close()
                    conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    conn.sock.settimeout(self.timeout)
                    time.sleep(0.02)
            if _peer_uid(conn.sock) != expected_uid:
                conn.sock.close()
                raise PermissionError("provider broker server UID mismatch")
            conn.putrequest("POST", "/v1/forward")
            conn.putheader("Host", "localhost")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(len(payload)))
            conn.endheaders(payload)
            response = conn.getresponse()
            data = response.read()
            response_headers = Message()
            for name, value in response.getheaders():
                response_headers.add_header(name, value)
            if response.status >= 400:
                raise urllib.error.URLError(
                    "provider egress broker denied request: " + data[:512].decode("utf-8", "replace")
                )
            result = addinfourl(BytesIO(data), response_headers, request.full_url, response.status)
            result.code = response.status
            return result
        except (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected) as exc:
            raise PermissionError("provider broker connection rejected by peer") from exc

    def terminate(
        self, *, plan_id: str = "", approval_id: str = "", task_id: str = "", epoch_id: str = "",
    ) -> bool:
        """Send termination command to provider broker over Unix socket."""
        payload = json.dumps({
            "plan_id": plan_id,
            "approval_id": approval_id,
            "task_id": task_id,
            "epoch_id": epoch_id,
        }).encode("utf-8")
        conn = http.client.HTTPConnection("localhost", timeout=self.timeout)
        conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.sock.settimeout(self.timeout)
        try:
            conn.sock.connect(self.socket_path)
            conn.putrequest("POST", "/v1/terminate")
            conn.putheader("Host", "localhost")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(len(payload)))
            conn.endheaders(payload)
            response = conn.getresponse()
            response.read()
            return response.status == 200
        except Exception:
            return False
        finally:
            try:
                conn.sock.close()
            except OSError:
                pass
