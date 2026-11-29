from __future__ import annotations

import json
import socket

import pytest

from whaxon.core.scope import ScopeManager
from whaxon.core.target_identity import normalize_target


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("EXAMPLE.COM.", ("example.com", "host")),
        ("https://EXAMPLE.COM.:443/path", ("example.com", "url")),
        ("https://bücher.example/", ("xn--bcher-kva.example", "url")),
        ("127.0.0.1:8443", ("127.0.0.1", "ip")),
        ("[2001:0db8::1]:443", ("2001:db8::1", "ip")),
        ("::ffff:127.0.0.1", ("127.0.0.1", "ip")),
        ("https://[::ffff:127.0.0.1]/", ("127.0.0.1", "url")),
        ("https://[2001:db8::1]:443/", ("2001:db8::1", "url")),
    ],
)
def test_target_identity_canonicalizes_equivalent_spellings(raw, expected):
    assert normalize_target(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "https://user:secret@example.com/",
        "ftp://example.com/",
        "http://example.com:65536/",
        "http://example.com:invalid/",
        "http://127.0.0.1\\\\@example.com/",
        "127.000.0.1",
        "0177.0.0.1",
        "2130706433",
        "0x7f000001",
        "example.com:",
        "example.com:0",
        "example.com/path",
        "example.com..",
        "bad..example",
    ],
)
def test_target_identity_rejects_ambiguous_or_unsafe_spellings(raw):
    assert normalize_target(raw)[0] == ""


def _dns_answer(ip: str, port: int):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]


def _scope(path, in_scope):
    path.write_text(json.dumps({
        "engagement": "canonical-target-test",
        "enabled": True,
        "in_scope": in_scope,
        "out_of_scope": [],
    }), encoding="utf-8")
    return ScopeManager(path)


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "169.254.1.2", "::1", "fd00::1"])
def test_hostname_dns_to_internal_address_requires_explicit_ip_scope(
    tmp_path, monkeypatch, ip,
):
    scope = _scope(tmp_path / "scope.json", ["scan.example.test"])
    monkeypatch.setattr(
        "whaxon.core.scope.socket.getaddrinfo",
        lambda _host, port, **_kwargs: _dns_answer(ip, port),
    )

    result = scope.resolve_for_execution("scan.example.test", port=443)

    assert not result.allowed
    assert "non-public" in result.reason
    assert result.addresses == ()


def test_hostname_dns_to_internal_address_is_allowed_when_explicitly_cidr_scoped(
    tmp_path, monkeypatch,
):
    scope = _scope(tmp_path / "scope.json", ["scan.example.test", "10.0.0.0/8"])
    calls = []
    monkeypatch.setattr(
        "whaxon.core.scope.socket.getaddrinfo",
        lambda host, port, **_kwargs: (calls.append((host, port)) or _dns_answer("10.1.2.3", port)),
    )

    result = scope.resolve_for_execution("SCAN.EXAMPLE.TEST.", port=443)

    assert result.allowed
    assert calls == [("scan.example.test", 443)]
    assert [item.sockaddr[0] for item in result.addresses] == ["10.1.2.3"]


def test_mixed_dns_answers_are_never_partially_pinned(tmp_path, monkeypatch):
    scope = _scope(tmp_path / "scope.json", ["scan.example.test", "192.0.2.0/24"])
    monkeypatch.setattr(
        "whaxon.core.scope.socket.getaddrinfo",
        lambda _host, port, **_kwargs: (
            _dns_answer("192.0.2.5", port) + _dns_answer("127.0.0.1", port)
        ),
    )

    result = scope.resolve_for_execution("scan.example.test", port=443)

    assert not result.allowed
    assert result.addresses == ()


def test_scope_and_resolution_share_the_same_canonical_host_identity(
    tmp_path, monkeypatch,
):
    scope = _scope(tmp_path / "scope.json", ["xn--bcher-kva.example"])
    calls = []
    monkeypatch.setattr(
        "whaxon.core.scope.socket.getaddrinfo",
        lambda host, port, **_kwargs: (
            calls.append((host, port)) or _dns_answer("8.8.8.8", port)
        ),
    )

    decision = scope.check("https://BÜCHER.example.:443/")
    assert decision.allowed
    result = scope.resolve_for_execution("bücher.example", port=443)

    assert result.allowed
    assert calls == [("xn--bcher-kva.example", 443)]



def test_hostname_scope_rules_are_canonicalized_with_target_identity(tmp_path):
    scope = _scope(
        tmp_path / "scope.json",
        ["bücher.example", "*.éxample.test"],
    )

    assert scope.in_scope == ["xn--bcher-kva.example", "*.xn--xample-9ua.test"]
    assert scope.check("https://BÜCHER.example.:443/").allowed
    assert scope.check("sub.éxample.test").allowed


@pytest.mark.parametrize("rule", ["2130706433", "0177.0.0.1", "bad..example"])
def test_ambiguous_hostname_scope_rules_are_rejected(tmp_path, rule):
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({
        "engagement": "ambiguous-rule-test",
        "enabled": True,
        "in_scope": [rule],
        "out_of_scope": [],
    }), encoding="utf-8")

    with pytest.raises(RuntimeError, match="malformed 'in_scope' rule"):
        ScopeManager(path)



def test_dns_query_identity_allows_canonical_service_labels_under_scope(tmp_path):
    scope = _scope(
        tmp_path / "scope.json",
        ["example.test", "*.example.test"],
    )

    assert scope.check_for_dns_query("_dmarc.example.test").allowed
    assert scope.check_for_dns_query("_DMARC.EXAMPLE.TEST.").allowed
    assert not scope.check_for_dns_query("_dmarc.other.test").allowed
