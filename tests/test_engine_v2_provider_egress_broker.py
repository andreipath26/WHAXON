from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request

import pytest

from whaxon.core.provider_authorization import (
    ProviderAuthorizationContext,
    ProviderCapabilityAuthority,
    ProviderCapabilityClaims,
    SqliteCapabilityNonceStore,
    create_provider_capability_nonce,
    provider_request_fingerprint,
)
from whaxon.core.provider_egress_broker import ProviderBrokerClient, ProviderEgressBroker


class _StubProviderHandler(BaseHTTPRequestHandler):
    hits = 0

    def do_POST(self):
        type(self).hits += 1
        size = int(self.headers.get("Content-Length", "0"))
        payload = self.rfile.read(size)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"received": payload.decode()}).encode())

    def log_message(self, *_args):
        pass


def _claims(origin: str, port: int, *, body: bytes = b'{"prompt":"authorized test"}', headers=None):
    import time
    now = int(time.time())
    return ProviderCapabilityClaims(
        issuer="test-broker",
        audience="provider-egress",
        plan_id="plan",
        plan_digest="a" * 64,
        task_id="task",
        attempt_id="attempt",
        approval_id="approval",
        provider_id="provider.test",
        provider_version="test-1",
        manifest_fingerprint="b" * 64,
        target=origin + "/",
        target_digest="c" * 64,
        request_digest=provider_request_fingerprint(
            origin + "/v1/infer?mode=test", "POST",
            headers if headers is not None else {"Content-type": "application/json"}, body,
        ),
        scope_digest="d" * 64,
        origin=origin,
        method="POST",
        path="/v1/infer?mode=test",
        port=port,
        protocol="http",
        issued_at=now,
        expires_at=now + 30,
        nonce=create_provider_capability_nonce(),
    )


def test_provider_request_is_served_by_unix_socket_broker(tmp_path):
    _StubProviderHandler.hits = 0
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _StubProviderHandler)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    port = upstream.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    body = b'{"prompt":"authorized test"}'
    headers = {"Content-type": "application/json"}
    claims = _claims(origin, port, body=body, headers=headers)
    authority = ProviderCapabilityAuthority(
        b"broker-test-key-material-at-least-32-bytes",
        issuer="test-broker",
        audience="provider-egress",
    )
    broker = ProviderEgressBroker(
        str(tmp_path / "egress.sock"),
        authority=authority,
        nonce_store=SqliteCapabilityNonceStore(tmp_path / "nonces.sqlite"),
        grant_resolver=lambda *_args: claims,
        revalidate=lambda current: current == claims,
        allow_loopback_http=True,
    )
    broker_thread = threading.Thread(target=broker.serve_forever, daemon=True)
    broker_thread.start()
    try:
        import time
        for _ in range(100):
            if (tmp_path / "egress.sock").exists():
                break
            time.sleep(0.01)
        req = Request(
            origin + claims.path,
            data=body,
            headers={"Content-type": "application/json"},
            method="POST",
        )
        context = ProviderAuthorizationContext("plan", "task", "attempt")
        with ProviderBrokerClient(str(tmp_path / "egress.sock"), expected_broker_uid=os.getuid()).open(
            req, authorization_context=context,
        ) as response:
            response_body = response.read()
        assert response.code == 200
        assert b"authorized test" in response_body
        assert _StubProviderHandler.hits == 1
    finally:
        broker.shutdown()
        broker_thread.join(timeout=2)
        upstream.shutdown()
        upstream.server_close()
        upstream_thread.join(timeout=2)


def test_revoked_provider_capability_never_opens_upstream_socket(tmp_path):
    _StubProviderHandler.hits = 0
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _StubProviderHandler)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    port = upstream.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    body = b"blocked"
    claims = _claims(origin, port, body=body, headers={})
    authority = ProviderCapabilityAuthority(
        b"broker-test-key-material-at-least-32-bytes",
        issuer="test-broker",
        audience="provider-egress",
    )
    broker = ProviderEgressBroker(
        str(tmp_path / "revoked.sock"),
        authority=authority,
        nonce_store=SqliteCapabilityNonceStore(tmp_path / "revoked-nonces.sqlite"),
        grant_resolver=lambda *_args: claims,
        revalidate=lambda _current: False,
        allow_loopback_http=True,
    )
    broker_thread = threading.Thread(target=broker.serve_forever, daemon=True)
    broker_thread.start()
    try:
        import time
        for _ in range(100):
            if (tmp_path / "revoked.sock").exists():
                break
            time.sleep(0.01)
        req = Request(origin + claims.path, data=body, method="POST")
        context = ProviderAuthorizationContext("plan", "task", "attempt")
        with pytest.raises(Exception, match="denied"):
            ProviderBrokerClient(str(tmp_path / "revoked.sock"), expected_broker_uid=os.getuid()).open(
                req, authorization_context=context,
            )
        assert _StubProviderHandler.hits == 0
    finally:
        broker.shutdown()
        broker_thread.join(timeout=2)
        upstream.shutdown()
        upstream.server_close()
        upstream_thread.join(timeout=2)


def test_external_backend_transport_without_explicit_context_denies_before_socket(monkeypatch):
    import urllib.request

    from whaxon.ai.providers.backends.base import BackendError, provider_urlopen

    def forbidden_socket(*_args, **_kwargs):
        raise AssertionError("denial must happen before creating a socket")

    monkeypatch.setattr("socket.socket", forbidden_socket)
    request = urllib.request.Request("https://api.example.test/v1/infer", method="POST")
    with pytest.raises(BackendError, match="requires broker authorization"):
        provider_urlopen(request)


def test_revocation_observed_at_connect_boundary(tmp_path, monkeypatch):
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _StubProviderHandler)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    port = upstream.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    body = b"boundary"
    claims = _claims(origin, port, body=body, headers={})
    authority = ProviderCapabilityAuthority(
        b"broker-test-key-material-at-least-32-bytes",
        issuer="test-broker",
        audience="provider-egress",
    )
    checks = []
    def revalidate(_claims):
        checks.append("check")
        # Signature verification, pre-socket, and pre-connect checks pass.
        # The post-connect / pre-send recheck observes revocation, so no HTTP
        # headers or prompt bytes are sent upstream.
        return len(checks) < 4

    broker = ProviderEgressBroker(
        str(tmp_path / "boundary.sock"),
        authority=authority,
        nonce_store=SqliteCapabilityNonceStore(tmp_path / "boundary-nonces.sqlite"),
        grant_resolver=lambda *_args: claims,
        revalidate=revalidate,
        allow_loopback_http=True,
    )
    thread = threading.Thread(target=broker.serve_forever, daemon=True)
    thread.start()
    try:
        import time
        for _ in range(100):
            if (tmp_path / "boundary.sock").exists():
                break
            time.sleep(0.01)
        request = Request(origin + claims.path, data=body, method="POST")
        context = ProviderAuthorizationContext("plan", "task", "attempt")
        with pytest.raises(Exception, match="denied"):
            ProviderBrokerClient(str(tmp_path / "boundary.sock"), expected_broker_uid=os.getuid()).open(
                request, authorization_context=context,
            )
        assert len(checks) == 4
        assert _StubProviderHandler.hits == 0
    finally:
        broker.shutdown()
        thread.join(timeout=2)
        upstream.shutdown()
        upstream.server_close()
        upstream_thread.join(timeout=2)


def test_unix_broker_rejects_unapproved_peer_uid(tmp_path):
    import os

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _StubProviderHandler)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    port = upstream.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    body = b"peer"
    claims = _claims(origin, port, body=body, headers={})
    authority = ProviderCapabilityAuthority(
        b"broker-test-key-material-at-least-32-bytes",
        issuer="test-broker",
        audience="provider-egress",
    )
    broker = ProviderEgressBroker(
        str(tmp_path / "peer.sock"),
        authority=authority,
        nonce_store=SqliteCapabilityNonceStore(tmp_path / "peer-nonces.sqlite"),
        grant_resolver=lambda *_args: claims,
        revalidate=lambda _claims: True,
        allow_loopback_http=True,
        allowed_client_uids={os.getuid() + 1},
    )
    thread = threading.Thread(target=broker.serve_forever, daemon=True)
    thread.start()
    try:
        import time
        for _ in range(100):
            if (tmp_path / "peer.sock").exists():
                break
            time.sleep(0.01)
        request = Request(origin + claims.path, data=body, method="POST")
        context = ProviderAuthorizationContext("plan", "task", "attempt")
        with pytest.raises(PermissionError):
            ProviderBrokerClient(str(tmp_path / "peer.sock"), expected_broker_uid=os.getuid()).open(
                request, authorization_context=context,
            )
        assert _StubProviderHandler.hits == 0
    finally:
        broker.shutdown()
        thread.join(timeout=2)
        upstream.shutdown()
        upstream.server_close()
        upstream_thread.join(timeout=2)


def test_broker_rejects_request_body_or_header_drift_before_upstream(tmp_path):
    _StubProviderHandler.hits = 0
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _StubProviderHandler)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    port = upstream.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    authorized_body = b"authorized"
    authorized_headers = {"Content-type": "application/json"}
    claims = _claims(origin, port, body=authorized_body, headers=authorized_headers)
    authority = ProviderCapabilityAuthority(
        b"broker-test-key-material-at-least-32-bytes",
        issuer="test-broker",
        audience="provider-egress",
    )
    broker = ProviderEgressBroker(
        str(tmp_path / "drift.sock"),
        authority=authority,
        nonce_store=SqliteCapabilityNonceStore(tmp_path / "drift-nonces.sqlite"),
        grant_resolver=lambda *_args: claims,
        revalidate=lambda current: current == claims,
        allow_loopback_http=True,
    )
    thread = threading.Thread(target=broker.serve_forever, daemon=True)
    thread.start()
    try:
        import time
        for _ in range(100):
            if (tmp_path / "drift.sock").exists():
                break
            time.sleep(0.01)
        context = ProviderAuthorizationContext("plan", "task", "attempt")
        for request in (
            Request(origin + claims.path, data=b"modified", headers=authorized_headers, method="POST"),
            Request(origin + claims.path, data=authorized_body, headers={"X-Other": "value"}, method="POST"),
        ):
            with pytest.raises(Exception, match="denied"):
                ProviderBrokerClient(str(tmp_path / "drift.sock"), expected_broker_uid=os.getuid()).open(
                    request, authorization_context=context,
                )
        assert _StubProviderHandler.hits == 0
    finally:
        broker.shutdown()
        thread.join(timeout=2)
        upstream.shutdown()
        upstream.server_close()
        upstream_thread.join(timeout=2)


def test_loopback_health_probe_exemption_rejects_query_body_and_custom_headers(monkeypatch):
    from urllib.request import Request

    from whaxon.ai.providers.backends.base import BackendError, provider_urlopen

    def forbidden_socket(*_args, **_kwargs):
        raise AssertionError("non-health loopback requests must not create a socket")

    monkeypatch.setattr("socket.socket", forbidden_socket)
    invalid_requests = (
        Request("http://127.0.0.1:11434/api/tags?exfil=1", method="GET"),
        Request("http://127.0.0.1:11434/api/tags", data=b"prompt", method="GET"),
        Request(
            "http://127.0.0.1:11434/api/tags",
            headers={"Authorization": "Bearer secret"},
            method="GET",
        ),
        Request(
            "http://127.0.0.1:11434/api/tags",
            headers={"X-Private": "secret"},
            method="GET",
        ),
    )
    for request in invalid_requests:
        with pytest.raises(BackendError, match=r"requires broker authorization|requires broker"):
            provider_urlopen(request, allow_loopback_http=True)


def test_loopback_provider_host_with_any_public_dns_answer_is_rejected(monkeypatch):
    import socket

    from whaxon.core.provider_egress_broker import (
        ProviderEgressDenied,
        _resolve_public,
    )

    calls = []

    def mixed_answers(host, port, *, type):
        calls.append((host, port, type))
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", mixed_answers)
    with pytest.raises(ProviderEgressDenied, match=r"outside loopback"):
        _resolve_public("localhost", 11434, allow_loopback=True)
    assert calls == [("localhost", 11434, socket.SOCK_STREAM)]


def test_ambiguous_transmission_is_never_retried(monkeypatch):
    import socket
    from unittest.mock import Mock

    from whaxon.core.provider_egress_broker import ProviderEgressDenied, _pinned_request

    claims = _claims("http://127.0.0.1:12345", 12345)
    addresses = [(socket.AF_INET, ("127.0.0.1", 12345)),
                 (socket.AF_INET, ("127.0.0.2", 12345))]
    sock = Mock()
    factory = Mock(return_value=sock)
    conn = Mock()
    conn.endheaders.side_effect = OSError("ambiguous partial write")
    monkeypatch.setattr("whaxon.core.provider_egress_broker._resolve_public",
                        lambda *args, **kwargs: addresses)
    monkeypatch.setattr("whaxon.core.provider_egress_broker.socket.socket", factory)
    monkeypatch.setattr("whaxon.core.provider_egress_broker.http.client.HTTPConnection",
                        lambda *args, **kwargs: conn)
    with pytest.raises(ProviderEgressDenied, match="retry denied"):
        _pinned_request(claims, {}, b"payload", 1, allow_loopback_http=True,
                        before_connect=lambda: True)
    assert factory.call_count == 1
    conn.endheaders.assert_called_once()
    sock.close.assert_called_once()


def test_revocation_before_response_delivery_denies_payload(monkeypatch):
    import socket
    from unittest.mock import Mock

    from whaxon.core.provider_egress_broker import ProviderEgressDenied, _pinned_request

    claims = _claims("http://127.0.0.1:12345", 12345)
    sock = Mock()
    conn = Mock()
    response = conn.getresponse.return_value
    response.read.return_value = b"private response"
    response.getheaders.return_value = []
    response.status = 200
    checks = iter([True, True, True, False])
    monkeypatch.setattr("whaxon.core.provider_egress_broker._resolve_public",
                        lambda *args, **kwargs: [(socket.AF_INET, ("127.0.0.1", 12345))])
    monkeypatch.setattr("whaxon.core.provider_egress_broker.socket.socket",
                        lambda *args, **kwargs: sock)
    monkeypatch.setattr("whaxon.core.provider_egress_broker.http.client.HTTPConnection",
                        lambda *args, **kwargs: conn)
    with pytest.raises(ProviderEgressDenied, match="before response delivery"):
        _pinned_request(claims, {}, b"payload", 1, allow_loopback_http=True,
                        before_connect=lambda: next(checks))
    conn.endheaders.assert_called_once()
    sock.close.assert_called_once()
