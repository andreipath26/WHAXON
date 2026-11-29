from __future__ import annotations

import os
import stat

import pytest

from whaxon.core.provider_authorization import (
    ProviderAuthorizationClaims,
    ProviderCapabilityAuthority,
    SqliteCapabilityNonceStore,
    create_provider_capability_nonce,
)


def _claims(*, nonce=None, issued_at=1000, expires_at=1010):
    return ProviderAuthorizationClaims(
        issuer="whaxon-egress-broker",
        audience="whaxon-provider-proxy",
        plan_id="plan-1",
        plan_digest="a" * 64,
        task_id="task-1",
        attempt_id="attempt-1",
        approval_id="approval-1",
        provider_id="provider.openai",
        provider_version="1.0",
        manifest_fingerprint="b" * 64,
        target="https://target.example.test/",
        target_digest="c" * 64,
        scope_digest="d" * 64,
        origin="https://api.example.test",
        method="POST",
        path="/v1/chat/completions",
        port=443,
        protocol="https",
        issued_at=issued_at,
        expires_at=expires_at,
        nonce=nonce or create_provider_capability_nonce(),
    )


def _expected(claims):
    return {
        "plan_id": claims.plan_id,
        "plan_digest": claims.plan_digest,
        "task_id": claims.task_id,
        "attempt_id": claims.attempt_id,
        "approval_id": claims.approval_id,
        "provider_id": claims.provider_id,
        "provider_version": claims.provider_version,
        "manifest_fingerprint": claims.manifest_fingerprint,
        "target": claims.target,
        "target_digest": claims.target_digest,
        "scope_digest": claims.scope_digest,
        "origin": claims.origin,
        "method": claims.method,
        "path": claims.path,
        "port": claims.port,
        "protocol": claims.protocol,
    }


def _authority():
    return ProviderCapabilityAuthority(
        b"broker-only-test-key-material-32-bytes!",
        issuer="whaxon-egress-broker",
        audience="whaxon-provider-proxy",
    )


def test_broker_capability_is_signed_single_use_and_context_bound(tmp_path):
    claims = _claims()
    authority = _authority()
    token = authority.issue(claims)
    replay_store = SqliteCapabilityNonceStore(tmp_path / "nonces.sqlite")
    verified = authority.verify(
        token,
        expected=_expected(claims),
        nonce_store=replay_store,
        revalidate=lambda value: value == claims,
        now=1001,
    )
    assert verified == claims

    with pytest.raises(PermissionError, match="already used"):
        authority.verify(
            token,
            expected=_expected(claims),
            nonce_store=replay_store,
            revalidate=lambda _value: True,
            now=1002,
        )


def test_capability_rejects_forged_signature_before_revalidation(tmp_path):
    claims = _claims()
    authority = _authority()
    token = authority.issue(claims)
    payload, signature = token.split(".", 1)
    forged = payload + "." + ("A" if signature[0] != "A" else "B") + signature[1:]
    called = False

    def revalidate(_claims):
        nonlocal called
        called = True
        return True

    with pytest.raises(ValueError, match="signature"):
        authority.verify(
            forged,
            expected=_expected(claims),
            nonce_store=SqliteCapabilityNonceStore(tmp_path / "nonces.sqlite"),
            revalidate=revalidate,
            now=1001,
        )
    assert called is False


@pytest.mark.parametrize(
    "field,value",
    (
        ("provider_id", "provider.other"),
        ("origin", "https://other.example.test"),
        ("method", "GET"),
        ("path", "/v1/other"),
        ("attempt_id", "attempt-other"),
        ("scope_digest", "e" * 64),
        ("target_digest", "f" * 64),
    ),
)
def test_capability_rejects_cross_context_reuse(tmp_path, field, value):
    claims = _claims()
    authority = _authority()
    expected = _expected(claims)
    expected[field] = value
    with pytest.raises(ValueError, match=field):
        authority.verify(
            authority.issue(claims),
            expected=expected,
            nonce_store=SqliteCapabilityNonceStore(tmp_path / "nonces.sqlite"),
            revalidate=lambda _claims: True,
            now=1001,
        )


def test_capability_rechecks_revocation_and_storage_fail_closed(tmp_path):
    claims = _claims()
    authority = _authority()
    token = authority.issue(claims)

    with pytest.raises(PermissionError, match="no longer valid"):
        authority.verify(
            token,
            expected=_expected(claims),
            nonce_store=SqliteCapabilityNonceStore(tmp_path / "revoked.sqlite"),
            revalidate=lambda _claims: False,
            now=1001,
        )

    # A missing/corrupt broker nonce store is not an authorization success.
    broken = tmp_path / "not-a-directory"
    broken.write_text("not sqlite", encoding="utf-8")
    with pytest.raises(PermissionError, match="already used"):
        authority.verify(
            token,
            expected=_expected(claims),
            nonce_store=SqliteCapabilityNonceStore(broken),
            revalidate=lambda _claims: True,
            now=1001,
        )


def test_expired_capability_fails_before_revalidation_or_nonce_consumption(tmp_path):
    claims = _claims(issued_at=900, expires_at=1000)
    called = False

    def revalidate(_claims):
        nonlocal called
        called = True
        return True

    with pytest.raises(ValueError, match="expired"):
        _authority().verify(
            _authority().issue(claims),
            expected=_expected(claims),
            nonce_store=SqliteCapabilityNonceStore(tmp_path / "nonces.sqlite"),
            revalidate=revalidate,
            now=1000,
        )
    assert called is False


def test_external_provider_http_origin_is_rejected():
    claims = _claims()
    claims = ProviderAuthorizationClaims(
        **{**claims.__dict__, "origin": "http://api.example.test", "protocol": "http", "port": 80},
    )
    with pytest.raises(ValueError, match="HTTPS"):
        _authority().issue(claims)


def test_broker_key_file_requires_broker_owner_and_private_permissions(tmp_path):
    key = tmp_path / "broker.key"
    key.write_bytes(b"k" * 32)
    key.chmod(stat.S_IRUSR | stat.S_IWUSR)
    authority = ProviderCapabilityAuthority.from_key_file(
        key, broker_uid=os.getuid(), issuer="broker", audience="proxy",
    )
    assert authority.issuer == "broker"

    key.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP)
    with pytest.raises(PermissionError, match="mode 0600"):
        ProviderCapabilityAuthority.from_key_file(
            key, broker_uid=os.getuid(), issuer="broker", audience="proxy",
        )
