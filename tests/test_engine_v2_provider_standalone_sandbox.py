from __future__ import annotations

from pathlib import Path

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
    assert "RuntimeDirectory=whaxon-core" in text
    assert "RuntimeDirectoryMode=0750" in text
