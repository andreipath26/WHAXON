"""Provider endpoints must use authenticated origins with explicit local HTTP exceptions."""
from __future__ import annotations

import ipaddress
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import uuid
from pathlib import Path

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


def test_both_provider_capable_services_have_fail_closed_systemd_egress_policy():
    root = Path(__file__).resolve().parents[1]
    for name in ("whaxon.service", "whaxon-workflow-worker.service"):
        unit = (root / name).read_text(encoding="utf-8")
        assert "IPAddressDeny=any" in unit, name
        if name == "whaxon.service":
            assert "IPAddressAllow=localhost" in unit, name
        else:
            assert "RestrictAddressFamilies=AF_UNIX" in unit, name
        service_section = unit.split("[Service]", 1)[1].split("[", 1)[0]
        unit_section = unit.split("[Service]", 1)[0]
        assert "RequiresMountsFor=" not in service_section, name
        assert "RequiresMountsFor=/var/lib/whaxon/data" in unit_section, name

    guidance = (root / "docs" / "ENGINE_V2_PROVIDER_EGRESS.md").read_text(encoding="utf-8")
    assert "authorized resolver and target IP" in guidance
    assert "blocked destination" in guidance
    assert "cryptographically bind" in guidance
    assert "whaxon.service" in guidance
    assert "whaxon-workflow-worker.service" in guidance


def test_provider_urlopen_disables_proxy_and_redirect_forwarding(monkeypatch):
    import urllib.request

    import whaxon.core.provider_egress_broker as broker_mod
    from whaxon.ai.providers.backends.base import provider_urlopen
    from whaxon.core.provider_authorization import ProviderAuthorizationContext

    seen = {}

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            seen["timeout"] = kwargs.get("timeout")

        def open(self, request, authorization_context=None):
            seen["request"] = request
            seen["context"] = authorization_context
            return "response"

    monkeypatch.setattr(broker_mod, "ProviderBrokerClient", _FakeClient)
    request = urllib.request.Request("https://provider.example.test/chat")
    context = ProviderAuthorizationContext("plan", "task", "attempt")

    assert provider_urlopen(request, timeout=7, authorization_context=context) == "response"
    assert seen["request"] is request
    assert seen["timeout"] == 7
    assert seen["context"] is context


def test_documented_provider_allowlist_contains_only_ip_networks():
    root = Path(__file__).resolve().parents[1]
    guide = (root / "docs" / "ENGINE_V2_PROVIDER_EGRESS.md").read_text(encoding="utf-8")
    lines = [line.strip() for line in guide.splitlines() if line.strip().startswith("IPAddressAllow=")]
    assert len(lines) >= 4
    for line in lines:
        value = line.partition("=")[2]
        assert value != "localhost"
        ipaddress.ip_network(value, strict=False)


def test_systemd_analyze_verifies_production_units_and_egress_dropins_when_available():
    analyzer = shutil.which("systemd-analyze")
    if analyzer is None:
        pytest.skip("systemd-analyze is not installed")

    repo_root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="whaxon-systemd-verify-") as temporary:
        root = Path(temporary)
        systemd = root / "etc" / "systemd" / "system"
        systemd.mkdir(parents=True)

        for name in ("whaxon.service", "whaxon-workflow-worker.service"):
            unit = (repo_root / name).read_text(encoding="utf-8")
            if name == "whaxon.service":
                start = unit.index("ExecStart=")
                end = unit.index('"whaxon.interfaces.web.server:create_app_factory()"', start)
                end += len('"whaxon.interfaces.web.server:create_app_factory()"')
                unit = unit[:start] + "ExecStart=/bin/true" + unit[end:]
            else:
                unit = "\n".join(
                    "ExecStart=/bin/true" if line.startswith("ExecStart=") else line
                    for line in unit.splitlines()
                ) + "\n"
            (systemd / name).write_text(unit, encoding="utf-8")
            dropin_dir = systemd / (name + ".d")
            dropin_dir.mkdir()
            (dropin_dir / "egress.conf").write_text(
                "[Service]\n"
                "IPAddressAllow=127.0.0.0/8\n"
                "IPAddressAllow=::1/128\n"
                "IPAddressAllow=192.0.2.53/32\n"
                "IPAddressAllow=198.51.100.24/32\n",
                encoding="utf-8",
            )

        # systemd-analyze --root checks ExecStart beneath its root and
        # resolves default ordering targets from the unit search path.
        target_dir = root / "usr" / "lib" / "systemd" / "system"
        target_dir.mkdir(parents=True)
        for target in ("sysinit.target", "network.target"):
            (target_dir / target).write_text(
                "[Unit]\nDescription=CI verifier stub\n",
                encoding="utf-8",
            )
        true_path = root / "bin" / "true"
        true_path.parent.mkdir(parents=True)
        true_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        true_path.chmod(0o755)

        result = subprocess.run(
            [analyzer, "verify", "--root", str(root),
             "whaxon.service", "whaxon-workflow-worker.service"],
            capture_output=True, text=True, timeout=15,
        )
        assert result.returncode == 0, result.stderr or result.stdout


def test_systemd_egress_filter_allows_loopback_and_denies_nonloopback_when_supported():
    if not Path("/run/systemd/system").exists() or shutil.which("systemd-run") is None:
        pytest.skip("systemd system manager is not available")

    command_prefix = []
    if os.geteuid() != 0:
        sudo = shutil.which("sudo")
        if sudo is None or subprocess.run([sudo, "-n", "true"], capture_output=True).returncode:
            pytest.skip("rootless test runner has no non-interactive systemd privileges")
        command_prefix = [sudo, "-n"]

    route_probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        route_probe.connect(("192.0.2.1", 9))
        nonloopback_ip = route_probe.getsockname()[0]
    except OSError as exc:
        pytest.skip(f"no non-loopback route for live cgroup probe: {exc}")
    finally:
        route_probe.close()
    if ipaddress.ip_address(nonloopback_ip).is_loopback:
        pytest.skip("route probe selected loopback; cannot test IPAddressDeny")

    def listener_for(address):
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((address, 0))
        server.listen(1)
        server.settimeout(4)
        return server

    allowed_server = listener_for("127.0.0.1")
    baseline_server = listener_for(nonloopback_ip)
    denied_server = listener_for(nonloopback_ip)
    allowed_port = allowed_server.getsockname()[1]
    baseline_port = baseline_server.getsockname()[1]
    denied_port = denied_server.getsockname()[1]
    accepted = {
        "loopback": threading.Event(),
        "host_nonloopback": threading.Event(),
        "filtered_nonloopback": threading.Event(),
    }

    def accept_one(server, event):
        try:
            conn, _ = server.accept()
            conn.close()
            event.set()
        except OSError:
            pass
        finally:
            server.close()

    threads = [
        threading.Thread(target=accept_one, args=(allowed_server, accepted["loopback"]), daemon=True),
        threading.Thread(target=accept_one, args=(baseline_server, accepted["host_nonloopback"]), daemon=True),
        threading.Thread(target=accept_one, args=(denied_server, accepted["filtered_nonloopback"]), daemon=True),
    ]
    for thread in threads:
        thread.start()

    # Prove the same host interface and listener are reachable without the
    # transient systemd cgroup policy before testing the filtered process.
    with socket.create_connection((nonloopback_ip, baseline_port), timeout=2):
        pass
    threads[1].join(timeout=2)
    assert accepted["host_nonloopback"].is_set(), "host could not reach non-loopback fixture"

    probe = (
        "import errno,socket; "
        f"s=socket.create_connection(('127.0.0.1',{allowed_port}),timeout=2); s.close(); "
        "s=socket.socket(); s.settimeout(2); "
        f"\ntry: s.connect(({nonloopback_ip!r},{denied_port}))\n"
        "except TimeoutError:\n"
        " pass  # cgroup BPF drops denied packets until connect timeout\n"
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
    for thread in (threads[0], threads[2]):
        thread.join(timeout=5)
    assert result.returncode == 0, result.stderr or result.stdout
    assert accepted["loopback"].is_set(), "loopback allowlist did not permit the local fixture"
    assert not accepted["filtered_nonloopback"].is_set(), "blocked non-loopback fixture received a connection"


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

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def open(self, request, authorization_context=None):
            return request.full_url

    import whaxon.core.provider_egress_broker as broker_mod
    from whaxon.core.provider_authorization import ProviderAuthorizationContext

    monkeypatch.setattr(broker_mod, "ProviderBrokerClient", _FakeClient)
    request = urllib.request.Request("http://127.0.0.1:11434/api/chat")
    context = ProviderAuthorizationContext("plan", "task", "attempt")

    with pytest.raises(ValueError, match="HTTPS"):
        provider_urlopen(request, authorization_context=context)
    assert provider_urlopen(request, allow_loopback_http=True, authorization_context=context) == request.full_url
