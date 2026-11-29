from __future__ import annotations

import json
import time
from urllib.request import Request

import pytest

from whaxon.core import Core
from whaxon.core.capabilities import CapabilityManifest
from whaxon.core.provider_authorization import (
    ProviderCapabilityAuthority,
    SqliteCapabilityNonceStore,
    provider_request_fingerprint,
)
from whaxon.core.provider_egress_broker import ProviderEgressBroker
from whaxon.core.workflow import WorkflowPlan, WorkflowTask


class _Bindings:
    def __init__(self, manifest):
        self._manifest = manifest

    def manifest_for(self, capability_id):
        assert capability_id == self._manifest.capability_id
        return self._manifest

    def plan_binding_valid(self, _task, _metadata):
        return True


def _core_with_approved_task(tmp_path, *, approve: bool):
    (tmp_path / "scope.json").write_text(json.dumps({
        "engagement": "provider grant fixture",
        "enabled": True,
        "in_scope": ["target.example.test"],
        "out_of_scope": [],
        "notes": "",
    }), encoding="utf-8")
    core = Core(tmp_path)
    core.create_mission("mission", "Bound provider request")
    body = b'{"input":"approved"}'
    headers = {"Content-type": "application/json"}
    origin = "https://provider.example.test"
    path = "/v1/infer"
    request = Request(origin + path, data=body, headers=headers, method="POST")
    request_digest = provider_request_fingerprint(
        request.full_url, request.get_method(), dict(request.header_items()), body,
    )
    manifest = CapabilityManifest(
        capability_id="fixture.provider_call",
        provider_id="fixture.provider",
        provider_version="2.1",
        transports=("https",),
        target_types=("hostname",),
        permissions=("network.provider",),
        side_effects=("network_traffic",),
        impact="high",
    )
    task = WorkflowTask(
        id="provider-task",
        capability_id=manifest.capability_id,
        target="target.example.test",
        inputs={
            "provider_origin": origin,
            "provider_method": "POST",
            "provider_path": path,
            "provider_port": 443,
            "provider_request_digest": request_digest,
        },
        permissions=("network.provider",),
        impact="high",
    )
    core.save_workflow_plan("plan", WorkflowPlan("mission", (task,)))
    core.providers = _Bindings(manifest)
    core.authorize_workflow_task = lambda _task: True
    if approve:
        assert core.grant_workflow_approval(
            "plan", task.id, "approval-1", "operator",
            expires_at=time.time() + 600,
        )
    claim = core.store.claim_ready_workflow_task("plan", "worker")
    assert claim is not None
    object.__setattr__(task, "_plan_id", "plan")
    object.__setattr__(task, "_attempt_id", claim["attempt_id"])
    return core, task, request, claim, manifest


def test_core_mints_broker_context_from_persisted_active_approval(tmp_path):
    core, task, request, _claim, manifest = _core_with_approved_task(tmp_path, approve=True)
    assert core.store.mark_workflow_dispatch_started(
        "plan", task._attempt_id, approval_required=True,
    )
    authority = ProviderCapabilityAuthority(
        b"broker-owned-test-material-at-least-32-bytes",
        issuer="test-broker", audience="provider-egress",
    )
    broker = ProviderEgressBroker(
        str(tmp_path / "provider.sock"),
        authority=authority,
        nonce_store=SqliteCapabilityNonceStore(tmp_path / "nonces.sqlite"),
        revalidate=core.revalidate_provider_capability,
    )

    context = core.provider_authorization_context(task, request, broker)

    assert context.claims.plan_id == "plan"
    assert context.claims.task_id == task.id
    assert context.claims.attempt_id == task._attempt_id
    assert context.claims.approval_id == "approval-1"
    assert context.claims.provider_id == manifest.provider_id
    assert context.claims.manifest_fingerprint == manifest.fingerprint
    assert context.claims.request_digest == task.inputs["provider_request_digest"]


def test_core_refuses_grant_without_active_persisted_approval(tmp_path):
    core, task, request, _claim, _manifest = _core_with_approved_task(tmp_path, approve=False)
    authority = ProviderCapabilityAuthority(
        b"broker-owned-test-material-at-least-32-bytes",
        issuer="test-broker", audience="provider-egress",
    )
    broker = ProviderEgressBroker(
        str(tmp_path / "provider.sock"),
        authority=authority,
        nonce_store=SqliteCapabilityNonceStore(tmp_path / "nonces.sqlite"),
        revalidate=core.revalidate_provider_capability,
    )
    with pytest.raises(PermissionError):
        core.provider_authorization_context(task, request, broker)
