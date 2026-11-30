"""G02 regression tests for authorization at request boundaries."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from whaxon.core.events import EventBus
from whaxon.core.findings import Finding
from whaxon.core.runner import ToolRunner
from whaxon.core.scope import ScopeMatch
from whaxon.core.validator import Validator


class _RedirectFixture(BaseHTTPRequestHandler):
    paths: list[str] = []
    redirect_location = "/sink?id=1"

    def do_GET(self):
        type(self).paths.append(self.path)
        if self.path.startswith("/source"):
            self.send_response(302)
            self.send_header("Location", type(self).redirect_location)
            self.end_headers()
            return
        body = b"You have an error in your SQL syntax"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def test_sqli_verifier_does_not_follow_redirect_to_unapproved_path():
    _RedirectFixture.paths = []
    server = HTTPServer(("127.0.0.1", 0), _RedirectFixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        finding = Finding(
            kind="sqli", severity="high", source="sqlmap",
            data={"parameter": "id"}, raw_line="controlled redirect fixture",
        )
        payload_dir = Path(__file__).resolve().parents[1] / "src" / "whaxon" / "data" / "payloads"
        status, reason = Validator(payload_dir).validate(
            finding, target_url=f"http://127.0.0.1:{server.server_port}/source?id=1",
        )

        assert status == "candidate"
        assert "redirect blocked" in reason
        assert len(_RedirectFixture.paths) == 1
        assert _RedirectFixture.paths[0].startswith("/source?")
        assert all(not path.startswith("/sink") for path in _RedirectFixture.paths)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)



class _RedirectSink(BaseHTTPRequestHandler):
    paths: list[str] = []

    def do_GET(self):
        type(self).paths.append(self.path)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_args):
        pass


def test_sqli_verifier_does_not_follow_cross_origin_redirect():
    _RedirectFixture.paths = []
    _RedirectSink.paths = []
    sink = HTTPServer(("127.0.0.1", 0), _RedirectSink)
    source = HTTPServer(("127.0.0.1", 0), _RedirectFixture)
    _RedirectFixture.redirect_location = (
        f"http://127.0.0.1:{sink.server_port}/sink?id=1"
    )
    threads = [
        threading.Thread(target=server.serve_forever, daemon=True)
        for server in (sink, source)
    ]
    for thread in threads:
        thread.start()
    try:
        finding = Finding(
            kind="sqli", severity="high", source="sqlmap",
            data={"parameter": "id"}, raw_line="cross-origin redirect fixture",
        )
        payload_dir = Path(__file__).resolve().parents[1] / "src" / "whaxon" / "data" / "payloads"
        status, reason = Validator(payload_dir).validate(
            finding, target_url=f"http://127.0.0.1:{source.server_port}/source?id=1",
        )
        assert status == "candidate"
        assert "redirect blocked" in reason
        assert _RedirectFixture.paths == ["/source?id=whaxon_baseline"]
        assert _RedirectSink.paths == []
    finally:
        _RedirectFixture.redirect_location = "/sink?id=1"
        for server in (source, sink):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=2)


class _MissingV2ExecutionService:
    """Legacy check-only objects must not authorize execution entry points."""

    def check(self, _target):
        return ScopeMatch(True, "legacy check", "legacy")


class _UnavailableV2ExecutionService:
    def check_for_execution(self, _target):
        raise OSError("scope storage unavailable")


async def test_runner_blocks_execution_when_v2_authorization_service_is_missing():
    runner = ToolRunner(EventBus(), catalog=None, scope=None)

    with pytest.raises(RuntimeError, match="authorization service is unavailable"):
        await runner.run_tool("nmap", "127.0.0.1")


async def test_runner_rejects_legacy_scope_check_fallback():
    runner = ToolRunner(
        EventBus(), catalog=None, scope=_MissingV2ExecutionService(),
    )

    with pytest.raises(RuntimeError, match="V2 execution authorization service"):
        await runner.run_tool("nmap", "127.0.0.1")


async def test_runner_propagates_scope_storage_failure_before_dispatch():
    runner = ToolRunner(
        EventBus(), catalog=None, scope=_UnavailableV2ExecutionService(),
    )

    with pytest.raises(OSError, match="scope storage unavailable"):
        await runner.run_tool("nmap", "127.0.0.1")


@pytest.mark.parametrize(
    ("method", "args"),
    [
        ("_run_smb_session", ("smb:tester@127.0.0.1", "whoami", 1)),
        ("_run_wmi_session", ("wmi:tester@127.0.0.1", "whoami", 1)),
        ("_run_ssh_session", ("ssh:tester@127.0.0.1", "whoami", 1)),
    ],
)
async def test_session_execution_helpers_require_v2_authorization(method, args):
    runner = ToolRunner(EventBus(), scope=None)

    with pytest.raises(RuntimeError, match="authorization service is unavailable"):
        await getattr(runner, method)(*args)


def test_msf_session_identity_requires_v2_authorization_service():
    runner = ToolRunner(EventBus(), scope=None)

    with pytest.raises(RuntimeError, match="authorization service is unavailable"):
        runner._authorize_session_host("127.0.0.1", source="test")


def test_unauthenticated_raw_process_method_is_not_public():
    # Process creation stays an internal ToolRunner primitive. Supported
    # callers must enter through run_tool after V2 authorization.
    assert not hasattr(ToolRunner, "run")
