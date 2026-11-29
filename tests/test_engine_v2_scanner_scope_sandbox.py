from __future__ import annotations

import ipaddress
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from whaxon.core.events import EventBus
from whaxon.core.runner import ToolRunner


@pytest.fixture(autouse=True)
def _private_runtime_dir(tmp_path, monkeypatch):
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    runtime.chmod(0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    monkeypatch.setenv("WHAXON_SCANNER_RUNTIME_DIR", str(runtime))


@dataclass
class _Pinned:
    sockaddr: tuple


@dataclass
class _Resolution:
    allowed: bool
    addresses: tuple


class _Scope:
    def __init__(self, resolution):
        self.resolution = resolution
        self.calls = []

    def resolve_for_execution(self, target, *, port):
        self.calls.append((target, port))
        return self.resolution


def test_tool_runner_launches_child_with_only_exact_resolved_ip_allowlist(monkeypatch):
    scope = _Scope(_Resolution(
        True,
        (_Pinned(("10.20.30.40", 1)), _Pinned(("fd00::1234", 1, 0, 0))),
    ))
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/systemd-run")
    runner = ToolRunner(EventBus(), scope=scope)

    argv = runner._sandbox_tool_argv(["/usr/bin/nmap", "-Pn", "host.example"], "host.example")

    assert scope.calls == [("host.example", 1)]
    assert argv[0] == "/usr/bin/systemd-run"
    assert "--property=IPAddressDeny=any" in argv
    assert not any(arg.startswith("--property=IPAddressAllow=127.") for arg in argv)
    assert "--property=BindReadOnlyPaths=/dev/null:/etc/resolv.conf" in argv
    assert "--property=InaccessiblePaths=/run/whaxon-egress /run/whaxon-core" in argv
    hosts_bind = next(arg for arg in argv if arg.startswith("--property=BindReadOnlyPaths=") and "whaxon-hosts-" in arg)
    hosts_path = hosts_bind.split("=", 1)[1].split(":", 1)[0]
    assert Path(hosts_path).read_text(encoding="ascii") == (
        "10.20.30.40 host.example\nfd00::1234 host.example\n"
    )
    assert "--property=IPAddressAllow=10.20.30.40/32" in argv
    assert not any(arg.endswith("IPAddressAllow=localhost") for arg in argv)
    assert "--property=IPAddressAllow=fd00::1234/128" in argv
    assert argv[-4:] == ["--", "/usr/bin/nmap", "-Pn", "host.example"]
    ToolRunner._cleanup_sandbox_hosts(argv)


def test_tool_runner_fails_before_child_without_sandbox_or_scope_pin(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    runner = ToolRunner(EventBus(), scope=_Scope(_Resolution(True, (_Pinned(("10.0.0.1", 1)),))))
    with pytest.raises(FileNotFoundError, match="per-task scanner egress"):
        runner._sandbox_tool_argv(["scanner"], "target.example")

    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/systemd-run")
    denied = ToolRunner(EventBus(), scope=_Scope(_Resolution(False, ())))
    with pytest.raises(RuntimeError, match="scope denied"):
        denied._sandbox_tool_argv(["scanner"], "target.example")


def test_tool_runner_strips_proxy_and_token_environment():
    clean = ToolRunner._sanitize_tool_environment({
        "PATH": "/usr/bin",
        "HTTP_PROXY": "http://proxy.invalid",
        "HTTPS_PROXY": "http://proxy.invalid",
        "OPENAI_API_KEY": "secret",
        "WHAXON_BROKER_TOKEN": "secret",
        "LANG": "C.UTF-8",
    })
    assert clean == {"PATH": "/usr/bin", "LANG": "C.UTF-8"}


def _non_loopback_host_ip():
    for item in socket.getaddrinfo(socket.gethostname(), None, type=socket.SOCK_STREAM):
        try:
            ip = ipaddress.ip_address(item[4][0].split("%", 1)[0])
        except ValueError:
            continue
        if not ip.is_loopback and ip.is_private:
            return str(ip)
    return None


def test_live_systemd_scope_allows_only_the_resolved_scanner_ip():
    systemd_run = shutil.which("systemd-run")
    host_ip = _non_loopback_host_ip()
    if not systemd_run or not host_ip:
        pytest.skip("live systemd per-task egress test requires systemd-run and a non-loopback interface")

    accepted = []
    stop = threading.Event()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host_ip, 0))
    server.listen(2)
    server.settimeout(0.4)
    port = server.getsockname()[1]
    def accept_while_open():
        while not stop.is_set():
            try:
                connection, _address = server.accept()
                accepted.append(True)
                connection.close()
            except TimeoutError:
                continue
            except OSError:
                return

    thread = threading.Thread(target=accept_while_open, daemon=True)
    thread.start()
    probe = (
        "import socket; s=socket.create_connection((%r,%d),timeout=2); "
        "s.sendall(b'x'); s.close()" % (host_ip, port)
    )
    common = [
        systemd_run, "--user", "--wait", "--collect", "--pipe", "--quiet",
        "--property=IPAddressDeny=any",
        "--property=RestrictAddressFamilies=AF_INET AF_INET6",
        "--property=InaccessiblePaths=/run/whaxon-egress /run/whaxon-core /run/whaxon-scanner",
    ]
    allowed = subprocess.run(
        [*common, f"--property=IPAddressAllow={host_ip}/32", "--", sys.executable, "-c", probe],
        capture_output=True, timeout=15, check=False,
    )
    if allowed.returncode != 0:
        server.close()
        pytest.skip("user systemd manager cannot apply live IPAddressAllow policy")
    time.sleep(0.2)
    assert accepted == [True], "the approved pinned scanner destination should be reachable"

    # A second connection to the same non-loopback listener must be denied
    # when the task's exact pin is absent from the transient scope.
    denied = subprocess.run(
        [*common, "--", sys.executable, "-c", probe],
        capture_output=True, timeout=15, check=False,
    )
    time.sleep(0.3)
    assert denied.returncode != 0
    assert accepted == [True], "the unpinned destination must not reach the listener"
    stop.set()
    server.close()
    thread.join(timeout=2)


def test_dns_rebinding_can_use_only_first_scope_resolution_pin(monkeypatch):
    scope = _Scope(_Resolution(True, (_Pinned(("198.51.100.10", 1)),)))
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/systemd-run")
    runner = ToolRunner(EventBus(), scope=scope)
    argv = runner._sandbox_tool_argv(["scanner", "flip.example.test"], "flip.example.test")
    allow_properties = [arg for arg in argv if arg.startswith("--property=IPAddressAllow=")]
    hosts_bind = next(arg for arg in argv if arg.startswith("--property=BindReadOnlyPaths=") and "whaxon-hosts-" in arg)
    hosts_path = hosts_bind.split("=", 1)[1].split(":", 1)[0]
    assert scope.calls == [("flip.example.test", 1)]
    assert allow_properties == ["--property=IPAddressAllow=198.51.100.10/32"]
    assert Path(hosts_path).read_text(encoding="ascii") == "198.51.100.10 flip.example.test\n"
    assert "--property=BindReadOnlyPaths=/dev/null:/etc/resolv.conf" in argv
    ToolRunner._cleanup_sandbox_hosts(argv)


@pytest.mark.asyncio
async def test_no_process_starts_when_sandbox_is_unavailable(monkeypatch):
    started = False

    async def forbidden_start(*_args, **_kwargs):
        nonlocal started
        started = True
        raise AssertionError("scanner subprocess must not start")

    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setattr("asyncio.create_subprocess_exec", forbidden_start)
    runner = ToolRunner(
        EventBus(),
        scope=_Scope(_Resolution(True, (_Pinned(("10.0.0.2", 1)),))),
    )
    with pytest.raises(FileNotFoundError, match="per-task scanner egress"):
        await runner._run_process(
            tool_id="fixture", argv=["scanner"], target="10.0.0.2",
        )
    assert started is False


def test_explicit_scope_pinned_loopback_is_the_only_loopback_allow(monkeypatch):
    scope = _Scope(_Resolution(True, (_Pinned(("127.0.0.1", 1)),)))
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/systemd-run")
    runner = ToolRunner(EventBus(), scope=scope)
    argv = runner._sandbox_tool_argv(
        ["scanner", "http://loopback.example.test/"], "loopback.example.test",
    )
    try:
        allow_properties = [
            arg for arg in argv if arg.startswith("--property=IPAddressAllow=")
        ]
        hosts_bind = next(
            arg for arg in argv
            if arg.startswith(
                "--property=BindReadOnlyPaths="
                + os.environ["WHAXON_SCANNER_RUNTIME_DIR"]
                + "/whaxon-hosts-"
            )
        )
        hosts_path = hosts_bind.split("=", 1)[1].split(":", 1)[0]
        assert allow_properties == ["--property=IPAddressAllow=127.0.0.1/32"]
        assert Path(hosts_path).read_text(encoding="ascii") == (
            "127.0.0.1 loopback.example.test\n"
        )
    finally:
        ToolRunner._cleanup_sandbox_hosts(argv)


def test_worker_service_denies_direct_network_and_configures_user_manager():
    unit = Path("whaxon-workflow-worker.service").read_text(encoding="utf-8")
    assert "IPAddressDeny=any" in unit
    assert "RestrictAddressFamilies=AF_UNIX" in unit
    assert "IPAddressAllow=localhost" not in unit
    assert "RuntimeDirectory=whaxon-core whaxon-scanner" in unit
    assert "XDG_RUNTIME_DIR=/run/whaxon-core" in unit
    assert "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/whaxon-core/bus" in unit
    assert "WHAXON_SCANNER_RUNTIME_DIR=/run/whaxon-scanner" in unit
    assert "BindReadOnlyPaths=-/run/user/" not in unit
    # Scanner services run in the whaxon user manager; this requires the
    # deployment's whaxon user manager to be enabled and reachable.
    assert "ExecStart=" in unit
