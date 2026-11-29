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

