"""G02 regression coverage for redirects, secondary requests, and auth-store outages."""
from __future__ import annotations

import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from whaxon.core.validator import Validator


class _RequestFixture(BaseHTTPRequestHandler):
    requests: list[str] = []
    redirect = False

    def do_GET(self):
        type(self).requests.append(self.path)
        if type(self).redirect:
            self.send_response(302)
            self.send_header("Location", "/secondary")
            self.end_headers()
            return
        body = b"ordinary response"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def _server():
    _RequestFixture.requests = []
    _RequestFixture.redirect = False
    server = HTTPServer(("127.0.0.1", 0), _RequestFixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _replay(validator: Validator, target_url: str):
    return validator._replay_ctx(
        {
            "method": "GET",
            "url": f"{target_url}/source?q=original",
            "parameter": "q",
        },
        target_url=target_url,
        kind="sqli",
    )


def test_request_context_redirect_is_blocked_before_secondary_request(tmp_path):
    server, thread = _server()
    _RequestFixture.redirect = True
    target = f"http://127.0.0.1:{server.server_port}"
    authorized_urls: list[str] = []
    try:
        result = _replay(
            Validator(
                tmp_path,
                authorize_request=lambda url: authorized_urls.append(url) or True,
            ),
            target,
        )

        assert result[0] == "candidate"
        assert "redirect blocked" in result[1]
        assert len(_RequestFixture.requests) == 1
        assert _RequestFixture.requests[0].startswith("/source?")
        assert not any(path.startswith("/secondary") for path in _RequestFixture.requests)
        # Only the original concrete URL is authorized; a blocked redirect
        # never becomes a follow-up request to authorize or execute.
        assert len(authorized_urls) == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_request_context_reauthorizes_each_secondary_request(tmp_path):
    server, thread = _server()
    target = f"http://127.0.0.1:{server.server_port}"
    authorized_urls: list[str] = []

    def authorize(url: str) -> bool:
        authorized_urls.append(url)
        # Simulate scope revocation between the first baseline request and
        # the next replay request.
        return len(authorized_urls) == 1

    try:
        result = _replay(
            Validator(tmp_path, authorize_request=authorize),
            target,
        )

        assert result[0] == "candidate"
        assert "scope authorization denied" in result[1]
        assert len(_RequestFixture.requests) == 1
        assert len(authorized_urls) == 2
        assert all(url.startswith(target + "/") for url in authorized_urls)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_request_context_authorization_store_outage_fails_closed(tmp_path):
    server, thread = _server()
    target = f"http://127.0.0.1:{server.server_port}"

    def authorize(_url: str) -> bool:
        raise sqlite3.OperationalError("authorization database is unavailable")

    try:
        result = _replay(
            Validator(tmp_path, authorize_request=authorize),
            target,
        )

        assert result[0] == "candidate"
        assert "authorization database is unavailable" in result[1]
        assert _RequestFixture.requests == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
