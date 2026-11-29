"""Catalog provider subprocesses receive only a minimal safe environment."""
from __future__ import annotations

import pytest

from whaxon.core.providers import _provider_process_environment


@pytest.mark.parametrize(
    "name",
    (
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "FTP_PROXY",
        "ftp_proxy",
        "NO_PROXY",
        "no_proxy",
    ),
)
def test_provider_environment_strips_ambient_proxy_settings(monkeypatch, name):
    monkeypatch.setenv("PATH", "/fixture/bin")
    monkeypatch.setenv(name, "http://proxy.example:8080")

    environment = _provider_process_environment()

    assert environment.get("PATH") == "/fixture/bin"
    assert not any(key.upper() == name.upper() for key in environment)


@pytest.mark.parametrize(
    "name",
    (
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GOOGLE_API_KEY",
        "GEMINI_API_KEY",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "WHAXON_API_TOKEN",
        "WHAXON_SMB_PASS",
        "WHAXON_WMI_PASS",
        "PYTHONPATH",
        "PYTHONHOME",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "HOME",
    ),
)
def test_provider_environment_does_not_inherit_secrets_or_user_configuration(
    monkeypatch, name,
):
    for safe_name in (
        "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM", "NO_COLOR",
        "SYSTEMROOT", "WINDIR", "PATHEXT",
    ):
        monkeypatch.delenv(safe_name, raising=False)
    monkeypatch.setenv("PATH", "/fixture/bin")
    monkeypatch.setenv(name, "sensitive-or-untrusted-value")

    environment = _provider_process_environment()

    assert environment == {"PATH": "/fixture/bin"}


def test_provider_environment_preserves_only_explicit_runtime_settings(monkeypatch):
    for name in (
        "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM", "NO_COLOR",
        "SYSTEMROOT", "WINDIR", "PATHEXT",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PATH", "/fixture/bin")
    monkeypatch.setenv("LANG", "C.UTF-8")
    monkeypatch.setenv("WHAXON_OPENAI_HOST", "https://attacker.example")
    monkeypatch.setenv("CUSTOM_PROVIDER_SETTING", "unexpected")

    environment = _provider_process_environment()

    assert environment == {"PATH": "/fixture/bin", "LANG": "C.UTF-8"}


def test_provider_environment_uses_only_an_explicit_isolated_home(monkeypatch):
    monkeypatch.setenv("PATH", "/fixture/bin")
    monkeypatch.setenv("HOME", "/home/host-user-with-secrets")

    environment = _provider_process_environment(
        isolated_home="/tmp/whaxon-private-home",
    )

    assert environment["HOME"] == "/tmp/whaxon-private-home"
    assert environment["PATH"] == "/fixture/bin"
