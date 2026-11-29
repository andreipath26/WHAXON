"""Provider endpoints must use authenticated origins with explicit local HTTP exceptions."""
from __future__ import annotations

import ipaddress
import os
import shutil
import socket
import subprocess
import threading
import uuid

import pytest

from whaxon.ai.providers.backends.base import validate_provider_endpoint
from whaxon.ai.providers.backends.ollama import OllamaBackend
from whaxon.ai.providers.backends.openai import OpenAIBackend


@pytest.mark.parametrize(
    "host",
    (
        "http://api.example.test",
        "https://user:secret@api.example.test",
        "https://api.example.test/path",
        "https://api.example.test?redirect=1",
        "https://api.example.test#fragment",
        "https://api.example.test:",
    ),
)
def test_external_provider_endpoint_rejects_non_origin_or_unauthenticated_url(host):
    with pytest.raises(ValueError):
        validate_provider_endpoint(host)


def test_external_provider_endpoint_accepts_https_origin():
    assert validate_provider_endpoint("https://api.example.test/") == "https://api.example.test"


@pytest.mark.parametrize(
    "host",
    (
        "http://api.example.test",
        "http://192.0.2.10:11434",
    ),
)
def test_http_provider_endpoint_is_limited_to_loopback(host):
    with pytest.raises(ValueError, match="loopback"):
        validate_provider_endpoint(host, allow_loopback_http=True)


@pytest.mark.parametrize(
    "host",
    (
        "http://127.0.0.1:11434",
        "http://[::1]:11434",
        "http://localhost:11434",
    ),
)
def test_explicit_local_ollama_endpoint_can_use_loopback_http(host):
    assert validate_provider_endpoint(host, allow_loopback_http=True) == host


def test_openai_backend_rejects_plain_http_custom_provider():
    with pytest.raises(ValueError, match="HTTPS"):
        OpenAIBackend(model="fixture", host="http://provider.example.test")


def test_ollama_backend_allows_loopback_http_but_rejects_remote_http():
    assert OllamaBackend(model="fixture", host="http://127.0.0.1:11434").host == (
        "http://127.0.0.1:11434"
    )
    with pytest.raises(ValueError, match="loopback"):
        OllamaBackend(model="fixture", host="http://provider.example.test:11434")


def test_workflow_worker_has_fail_closed_systemd_egress_filter():
    from pathlib import Path

    service = Path(__file__).resolve().parents[1] / "whaxon-workflow-worker.service"
    unit = service.read_text(encoding="utf-8")

    assert "IPAddressDeny=any" in unit
    assert "IPAddressAllow=localhost" in unit

    guidance = (
        Path(__file__).resolve().parents[1]
        / "docs"
        / "ENGINE_V2_PROVIDER_EGRESS.md"
    ).read_text(encoding="utf-8")
    assert "authorized resolver and target IP" in guidance
    assert "blocked destination" in guidance


def test_provider_urlopen_disables_proxy_and_redirect_forwarding(monkeypatch):
    import urllib.request

    from whaxon.ai.providers.backends.base import provider_urlopen

    seen = {}

    class _Opener:
        def open(self, request, timeout=None):
            seen["request"] = request
            seen["timeout"] = timeout
            return "response"

    def fake_build_opener(*handlers):
        seen["handlers"] = handlers
        return _Opener()

    monkeypatch.setattr(urllib.request, "build_opener", fake_build_opener)
    request = urllib.request.Request("https://provider.example.test/chat")

    assert provider_urlopen(request, timeout=7) == "response"
    assert seen["request"] is request
    assert seen["timeout"] == 7
    assert any(
        isinstance(handler, urllib.request.ProxyHandler)
        and handler.proxies == {}
        for handler in seen["handlers"]
    )
    redirect_handler = next(
        handler for handler in seen["handlers"]
        if isinstance(handler, urllib.request.HTTPRedirectHandler)
    )
    assert redirect_handler.redirect_request(
        request, None, 302, "Found", {}, "https://other.example.test/chat",
    ) is None


def test_worker_egress_policy_and_documented_allowlist_are_ip_literals():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    unit = (root / "whaxon-workflow-worker.service").read_text(encoding="utf-8")
    assert "IPAddressDeny=any" in unit
    assert "IPAddressAllow=localhost" in unit

    guide = (root / "docs" / "ENGINE_V2_PROVIDER_EGRESS.md").read_text(encoding="utf-8")
    lines = [line.strip() for line in guide.splitlines() if line.strip().startswith("IPAddressAllow=")]
    assert len(lines) >= 4
    for line in lines:
        value = line.partition("=")[2]
        assert value != "localhost"
        ipaddress.ip_network(value, strict=False)


def test_systemd_analyze_accepts_workflow_worker_unit_when_available():
    analyzer = shutil.which("systemd-analyze")
    if analyzer is None:
        pytest.skip("systemd-analyze is not installed")

    from pathlib import Path

    unit = Path(__file__).resolve().parents[1] / "whaxon-workflow-worker.service"
    result = subprocess.run(
        [analyzer, "verify", str(unit)], capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr or result.stdout


def test_systemd_egress_filter_allows_loopback_and_denies_other_addresses_when_supported():
    from pathlib import Path

    if not Path("/run/systemd/system").exists() or shutil.which("systemd-run") is None:
        pytest.skip("systemd system manager is not available")

    command_prefix = []
    if os.geteuid() != 0:
        sudo = shutil.which("sudo")
        if sudo is None or subprocess.run([sudo, "-n", "true"], capture_output=True).returncode:
            pytest.skip("rootless test runner has no non-interactive systemd privileges")
        command_prefix = [sudo, "-n"]

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    accepted = threading.Event()

    def accept_local():
        listener.settimeout(5)
        try:
            conn, _ = listener.accept()
            conn.close()
            accepted.set()
        except OSError:
            pass
        finally:
            listener.close()

    thread = threading.Thread(target=accept_local, daemon=True)
    thread.start()
    probe = (
        "import errno,socket; "
        f"s=socket.create_connection(('127.0.0.1',{port}),timeout=2); s.close(); "
        "s=socket.socket(); s.settimeout(2); "
        "\ntry: s.connect(('198.51.100.1',443))\n"
        "except OSError as e:\n"
        " assert e.errno in (errno.EACCES,errno.EPERM), repr(e)\n"
        "else:\n raise AssertionError('non-loopback egress was not denied')\n"
    )
    unit_name = "whaxon-g02-egress-" + uuid.uuid4().hex[:12]
    result = subprocess.run(
        [
            *command_prefix, shutil.which("systemd-run"), "--quiet", "--wait",
            "--pipe", "--collect", "--unit=" + unit_name, "-p",
            "IPAddressDeny=any", "-p", "IPAddressAllow=localhost", "--",
            shutil.which("python3"), "-c", probe,
        ], capture_output=True, text=True, timeout=20,
    )
    thread.join(timeout=6)
    assert result.returncode == 0, result.stderr or result.stdout
    assert accepted.is_set(), "loopback allowlist did not permit the local fixture"


def test_provider_urlopen_rejects_remote_http_before_opening(monkeypatch):
    import urllib.request

    from whaxon.ai.providers.backends.base import provider_urlopen

    def unexpected_open(*_args, **_kwargs):
        raise AssertionError("socket opener must not be constructed for remote HTTP")

    monkeypatch.setattr(urllib.request, "build_opener", unexpected_open)
    request = urllib.request.Request("http://provider.example.test/chat")
    with pytest.raises(ValueError, match="HTTPS"):
        provider_urlopen(request)


def test_provider_urlopen_accepts_loopback_http_only_when_explicit(monkeypatch):
    import urllib.request

    from whaxon.ai.providers.backends.base import provider_urlopen

    class _Opener:
        def open(self, request, timeout=None):
            return request.full_url

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_handlers: _Opener())
    request = urllib.request.Request("http://127.0.0.1:11434/api/chat")

    with pytest.raises(ValueError, match="HTTPS"):
        provider_urlopen(request)
    assert provider_urlopen(request, allow_loopback_http=True) == request.full_url
