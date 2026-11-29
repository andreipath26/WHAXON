"""Provider endpoints must use authenticated origins with explicit local HTTP exceptions."""
from __future__ import annotations

import pytest

from whaxon.ai.providers.backends.base import validate_provider_endpoint
from whaxon.ai.providers.backends.openai import OpenAIBackend
from whaxon.ai.providers.backends.ollama import OllamaBackend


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
