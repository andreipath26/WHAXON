from __future__ import annotations

import os
import stat
from dataclasses import replace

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
        request_digest="e" * 64,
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
    return claims



def test_new_nonce_does_not_reset_one_request_per_attempt_budget(tmp_path):
    from whaxon.core.provider_authorization import ProviderCapabilityClaims

    authority = ProviderCapabilityAuthority(
        b"test-broker-key-material-at-least-32-bytes",
        issuer="whaxon-egress-broker",
        audience="whaxon-provider-proxy",
    )
    store = SqliteCapabilityNonceStore(tmp_path / "uses.sqlite")
    first = _claims()
    first_token = authority.issue(first)
    authority.verify(
        first_token, expected=first, nonce_store=store,
        revalidate=lambda _claims: True, now=1001,
    )

    second = replace(first, nonce=create_provider_capability_nonce())
    assert isinstance(second, ProviderCapabilityClaims)
    second_token = authority.issue(second)
    with pytest.raises(PermissionError, match="already used"):
        authority.verify(
            second_token, expected=second, nonce_store=store,
            revalidate=lambda _claims: True, now=1001,
        )

    # The first token expires at 1010, but the same attempt is still active.
    # A newly signed token and nonce must not restore the attempt budget.
    retry_after_expiry = replace(
        first, nonce=create_provider_capability_nonce(), issued_at=1020, expires_at=1030,
    )
    retry_token = authority.issue(retry_after_expiry)
    with pytest.raises(PermissionError, match="already used"):
        authority.verify(
            retry_token, expected=retry_after_expiry, nonce_store=store,
            revalidate=lambda _claims: True, now=1021,
        )
