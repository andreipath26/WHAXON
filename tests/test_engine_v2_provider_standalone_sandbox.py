from __future__ import annotations

from pathlib import Path

import pytest

from whaxon import security_launcher


def test_standalone_launcher_applies_deny_all_ip_policy_and_scrubs_environment(monkeypatch):
    captured = {}

    class Result:
        returncode = 0

    monkeypatch.setenv("HTTP_PROXY", "http://attacker.invalid:8080")
    monkeypatch.setenv("OPENAI_API_KEY", "must-not-inherit")
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setattr(security_launcher.shutil, "which", lambda _name: "/usr/bin/systemd-run")
    monkeypatch.setattr(security_launcher, "_has_user_manager", lambda: True)

    def fake_run(command, *, env, check):
        captured.update(command=command, env=env, check=check)
        return Result()

    monkeypatch.setattr(security_launcher.subprocess, "run", fake_run)
    assert security_launcher.run_hardened_entrypoint(
        "whaxon.cli", app_name="whaxon", argv=["--version"],
    ) == 0
    assert "--scope" in captured["command"]
    assert "--wait" not in captured["command"]
    assert "--pipe" not in captured["command"]
    assert "--property=IPAddressDeny=any" in captured["command"]
    assert not any("IPAddressAllow=" in arg for arg in captured["command"])
    assert "HTTP_PROXY" not in captured["env"]
    assert "OPENAI_API_KEY" not in captured["env"]
    assert captured["check"] is False


def test_standalone_launcher_keeps_local_commands_available_without_user_manager(monkeypatch):
    captured = {}

    class Result:
        returncode = 0

    monkeypatch.setattr(security_launcher.shutil, "which", lambda _name: None)
    monkeypatch.setattr(security_launcher, "_has_user_manager", lambda: False)

    def fake_run(command, *, env, check):
        captured.update(command=command, env=env, check=check)
        return Result()

    monkeypatch.setattr(security_launcher.subprocess, "run", fake_run)
    assert security_launcher.run_hardened_entrypoint(
        "whaxon.cli", app_name="whaxon", argv=["--version"],
    ) == 0
    assert captured["command"][0]
    assert "systemd-run" not in captured["command"]
    assert captured["check"] is False


def test_standalone_launcher_propagates_systemd_filter_failure(monkeypatch):
    class Result:
        returncode = 1

    monkeypatch.setattr(security_launcher.shutil, "which", lambda _name: "/usr/bin/systemd-run")
    monkeypatch.setattr(security_launcher, "_has_user_manager", lambda: True)
    monkeypatch.setattr(
        security_launcher.subprocess, "run",
        lambda *_args, **_kwargs: Result(),
    )
    assert security_launcher.run_hardened_entrypoint(
        "whaxon.cli", app_name="whaxon",
    ) == 1


def test_windows_launcher_keeps_required_system_environment(monkeypatch):
    monkeypatch.setattr(security_launcher.os, "name", "nt")
    monkeypatch.setenv("SYSTEMROOT", r"C:\\Windows")
    monkeypatch.setenv("WINDIR", r"C:\\Windows")
    monkeypatch.setenv("COMSPEC", r"C:\\Windows\\System32\\cmd.exe")
    monkeypatch.setenv("HTTP_PROXY", "http://attacker.invalid:8080")

    environment = security_launcher._safe_environment()

    assert environment["SYSTEMROOT"] == r"C:\\Windows"
    assert environment["WINDIR"] == r"C:\\Windows"
    assert environment["COMSPEC"] == r"C:\\Windows\\System32\\cmd.exe"
    assert "HTTP_PROXY" not in environment



def test_worker_service_hides_home_and_exposes_only_the_user_bus():
    unit = Path(__file__).resolve().parents[1] / "whaxon-workflow-worker.service"
    text = unit.read_text(encoding="utf-8")

    assert "ProtectHome=true" in text
    assert "BindReadOnlyPaths=/run/user/%U/bus" in text
    assert "BindReadOnlyPaths=/run/user/%U\n" not in text
    assert "WHAXON_CORE_RUNTIME_DIR=/run/whaxon-core" in text
    assert "RuntimeDirectory=whaxon-core" in text
    assert "RuntimeDirectoryMode=0750" in text



def test_runner_uses_pinned_hosts_in_worker_runtime_directory(tmp_path, monkeypatch):
    from types import SimpleNamespace

    import shutil

    from whaxon.core.runner import ToolRunner

    runtime = tmp_path / "whaxon-core"
    runtime.mkdir(mode=0o750)
    runtime.chmod(0o750)
    user_runtime = tmp_path / "user-runtime"
    user_runtime.mkdir(mode=0o700)
    requested = {}

    def resolve(host, *, port):
        requested.update(host=host, port=port)
        return SimpleNamespace(
            allowed=True,
            addresses=(SimpleNamespace(sockaddr=("192.0.2.44", port)),),
        )

    runner = object.__new__(ToolRunner)
    runner._scope = SimpleNamespace(resolve_for_execution=resolve)
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/systemd-run")
    monkeypatch.setenv("WHAXON_CORE_RUNTIME_DIR", str(runtime))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(user_runtime))

    target = "https://scanner.example.test/path"
    command = runner._sandbox_tool_argv(["/usr/bin/ffuf", "-u", target], target)

    assert requested == {"host": "scanner.example.test", "port": 443}
    bind = next(arg for arg in command if arg.startswith("--property=BindReadOnlyPaths="))
    pinned_hosts = Path(bind.split("=", 1)[1].split(":", 1)[0])
    assert pinned_hosts.parent == runtime
    assert pinned_hosts.read_text(encoding="ascii") == "192.0.2.44 scanner.example.test\n"
    assert "--property=IPAddressAllow=192.0.2.44/32" in command
    assert "--property=IPAddressDeny=any" in command


def test_provider_store_outage_fails_before_upstream_socket(tmp_path, monkeypatch):
    import sqlite3
    from types import SimpleNamespace

    import whaxon.core.provider_egress_broker as broker_module
    from whaxon.core.provider_egress_broker import ProviderEgressBroker

    upstream_attempts = []

    def upstream(*_args, **_kwargs):
        upstream_attempts.append(True)
        raise AssertionError("upstream socket must not be opened")

    def unavailable(*_args, **_kwargs):
        raise sqlite3.OperationalError("authorization store unavailable")

    monkeypatch.setattr(broker_module, "_pinned_request", upstream)
    broker = ProviderEgressBroker(
        str(tmp_path / "unavailable.sock"),
        authority=SimpleNamespace(issuer="issuer", audience="audience"),
        nonce_store=SimpleNamespace(),
        revalidate=lambda _claims: True,
        grant_resolver=unavailable,
        allow_loopback_http=True,
    )
    payload = {
        "plan_id": "plan",
        "task_id": "task",
        "attempt_id": "attempt",
        "url": "http://127.0.0.1:11434/api/chat",
        "method": "POST",
        "headers": {"Content-Type": "application/json"},
        "body": "{}".encode().hex(),
    }

    with pytest.raises(sqlite3.OperationalError, match="store unavailable"):
        broker._handle(payload)
    assert upstream_attempts == []
