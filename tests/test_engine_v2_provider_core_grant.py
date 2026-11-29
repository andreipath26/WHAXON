from __future__ import annotations

import json
import os
import time
from urllib.request import Request

import pytest

from whaxon.core import Core
from whaxon.core.capabilities import CapabilityManifest
from whaxon.core.provider_authorization import provider_request_fingerprint
from whaxon.core.provider_authorization_ipc import (
    CoreAuthorizationIPCClient,
    CoreAuthorizationIPCServer,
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


def test_core_derives_claims_and_context_from_persisted_active_approval(tmp_path):
    core, task, request, _claim, manifest = _core_with_approved_task(tmp_path, approve=True)
    assert core.store.mark_workflow_dispatch_started(
        "plan", task._attempt_id, approval_required=True,
    )
    event = next(
        event for event in core.store.list_workflow_events("plan", limit=1000)
        if event.get("attempt_id") == task._attempt_id
        and event.get("event_type") == "dispatch_started"
    )
    assert event["task_ref"] != task.id

    claims = core.derive_provider_capability_claims(
        task, request, "test-broker", "provider-egress",
    )
    context = core.provider_authorization_context(task)

    assert context.plan_id == "plan"
    assert context.task_id == task.id
    assert context.attempt_id == task._attempt_id
    assert claims.plan_id == "plan"
    assert claims.task_id == task.id
    assert claims.attempt_id == task._attempt_id
    assert claims.approval_id == "approval-1"
    assert claims.provider_id == manifest.provider_id
    assert claims.manifest_fingerprint == manifest.fingerprint
    assert claims.request_digest == task.inputs["provider_request_digest"]

def test_core_refuses_claims_without_active_persisted_approval(tmp_path):
    core, task, request, _claim, _manifest = _core_with_approved_task(tmp_path, approve=False)
    assert core.store.mark_workflow_dispatch_started(
        "plan", task._attempt_id, approval_required=False,
    )
    with pytest.raises(PermissionError):
        core.derive_provider_capability_claims(
            task, request, "test-broker", "provider-egress",
        )


def test_real_ollama_backend_uses_core_context_and_broker_socket(tmp_path, monkeypatch):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    import whaxon.core.provider_authorization_ipc as auth_ipc
    import whaxon.core.provider_egress_broker as broker_module
    from whaxon.ai.providers.backends.ollama import OllamaBackend
    from whaxon.ai.providers.llm import LLMProvider, _slim_catalog, _slim_history
    from whaxon.core.provider_authorization import (
        ProviderCapabilityAuthority,
        SqliteCapabilityNonceStore,
    )

    class StubHandler(BaseHTTPRequestHandler):
        hits = 0

        def do_POST(self):
            type(self).hits += 1
            size = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(size)
            payload = json.dumps({
                "message": {"content": '{"kind":"stop","rationale":"brokered result"}'},
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            pass

    StubHandler.hits = 0
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), StubHandler)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    port = upstream.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    backend = OllamaBackend("fixture-model")
    llm = LLMProvider(backend)
    goal, history, catalog, scope_summary = "approved goal", [], [], {}
    step, max_steps, phase = 1, 1, "recon"
    user = json.dumps({
        "GOAL": goal,
        "CATALOG": _slim_catalog(catalog),
        "SCOPE": scope_summary,
        "HISTORY": _slim_history(history),
        "STEP": step,
        "MAX_STEPS": max_steps,
        "PHASE": phase,
        "PRIOR_RUNS": {},
        "PHASE_RULES": (
            "To propose moving to a new kill-chain phase, emit an "
            "ask_human Action with proposed_phase set to one of: "
            "recon, enumeration, vulnerability, initial-access, "
            "post-access, lateral, done. The human will approve or "
            "reject; the current PHASE only changes on approval."
        ),
    }, default=str)
    messages = [
        {"role": "system", "content": llm._system},
        {"role": "user", "content": user},
    ]
    body = json.dumps({
        "model": "fixture-model",
        "messages": messages,
        "stream": False,
        "options": {"temperature": 0.1},
    }).encode()
    request = Request(
        origin + "/api/chat", data=body,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    request_digest = provider_request_fingerprint(
        request.full_url, request.get_method(), dict(request.header_items()), body,
    )

    (tmp_path / "scope.json").write_text(json.dumps({
        "engagement": "provider broker E2E",
        "enabled": True,
        "in_scope": ["target.example.test"],
        "out_of_scope": [],
        "notes": "",
    }), encoding="utf-8")
    core = Core(tmp_path)
    core.create_mission("broker-mission", "Authorized provider request")
    manifest = CapabilityManifest(
        capability_id="fixture.ollama_call",
        provider_id="fixture.ollama",
        provider_version="1.0",
        transports=("http",),
        target_types=("hostname",),
        permissions=("network.provider",),
        side_effects=("network_traffic",),
        impact="high",
    )
    task = WorkflowTask(
        id="ollama-task",
        capability_id=manifest.capability_id,
        target="target.example.test",
        inputs={
            "provider_origin": origin,
            "provider_method": "POST",
            "provider_path": "/api/chat",
            "provider_port": port,
            "provider_request_digest": request_digest,
        },
        permissions=("network.provider",),
        impact="high",
    )
    core.save_workflow_plan("ollama-plan", WorkflowPlan("broker-mission", (task,)))
    core.providers = _Bindings(manifest)
    core.authorize_workflow_task = lambda _task: True
    assert core.grant_workflow_approval(
        "ollama-plan", task.id, "ollama-approval", "operator",
        expires_at=time.time() + 600,
    )
    claimed = core.store.claim_ready_workflow_task("ollama-plan", "worker")
    assert claimed is not None
    object.__setattr__(task, "_plan_id", "ollama-plan")
    object.__setattr__(task, "_attempt_id", claimed["attempt_id"])
    assert core.store.mark_workflow_dispatch_started(
        "ollama-plan", task._attempt_id, approval_required=True,
    )
    context = core.provider_authorization_context(task)

    monkeypatch.setattr(
        auth_ipc, "CORE_UID_FILE", str(tmp_path / "core.uid"),
    )
    core_ipc = CoreAuthorizationIPCServer(
        core,
        socket_path=str(tmp_path / "core-auth.sock"),
        allowed_client_uids={os.getuid()},
    )
    core_ipc_thread = threading.Thread(target=core_ipc.serve_forever, daemon=True)
    core_ipc_thread.start()
    core_client = CoreAuthorizationIPCClient(
        socket_path=str(tmp_path / "core-auth.sock"),
        expected_core_uid=os.getuid(),
    )
    broker = ProviderEgressBroker(
        str(tmp_path / "ollama-broker.sock"),
        authority=ProviderCapabilityAuthority(
            b"isolated-broker-test-key-material-at-least-32-bytes",
            issuer="test-broker", audience="provider-egress",
        ),
        nonce_store=SqliteCapabilityNonceStore(tmp_path / "ollama-nonces.sqlite"),
        revalidate=core_client.revalidate,
        grant_resolver=core_client.derive,
        allow_loopback_http=True,
    )
    broker_thread = threading.Thread(target=broker.serve_forever, daemon=True)
    broker_thread.start()
    real_client = broker_module.ProviderBrokerClient
    monkeypatch.setattr(
        broker_module, "ProviderBrokerClient",
        lambda timeout=60.0: real_client(
            str(tmp_path / "ollama-broker.sock"),
            expected_broker_uid=os.getuid(), timeout=timeout,
        ),
    )
    try:
        import time as _time
        for _ in range(100):
            if (tmp_path / "ollama-broker.sock").exists():
                break
            _time.sleep(0.01)
        backend.host = origin
        object.__setattr__(task, "_provider_authorization_context", context)
        action = llm.plan_step(
            goal, history, catalog, scope_summary, step, max_steps,
            workflow_task=task,
        )
        assert action.kind == "stop"
        assert action.rationale == "brokered result"
        assert StubHandler.hits == 1
    finally:
        broker.shutdown()
        broker_thread.join(timeout=2)
        core_ipc.shutdown()
        core_ipc_thread.join(timeout=2)
        upstream.shutdown()
        upstream.server_close()
        upstream_thread.join(timeout=2)


def test_core_authorization_ipc_rejects_wrong_peer_uid(tmp_path, monkeypatch):
    import threading

    import whaxon.core.provider_authorization_ipc as ipc_module

    core, task, request, _claim, _manifest = _core_with_approved_task(tmp_path, approve=True)
    assert core.store.mark_workflow_dispatch_started(
        "plan", task._attempt_id, approval_required=True,
    )
    monkeypatch.setattr(
        ipc_module, "CORE_UID_FILE", str(tmp_path / "core.uid"),
    )
    server = CoreAuthorizationIPCServer(
        core,
        socket_path=str(tmp_path / "restricted-core.sock"),
        allowed_client_uids={os.getuid() + 1},
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        import time as _time
        for _ in range(100):
            if (tmp_path / "restricted-core.sock").exists():
                break
            _time.sleep(0.01)
        client = CoreAuthorizationIPCClient(
            socket_path=str(tmp_path / "restricted-core.sock"),
            expected_core_uid=os.getuid(),
        )
        with pytest.raises(PermissionError):
            client.derive(
                "plan", task.id, task._attempt_id, request.full_url,
                request.get_method(), dict(request.header_items()), request.data or b"",
                "broker", "audience",
            )
    finally:
        server.shutdown()
        thread.join(timeout=2)


def test_ollama_prompt_without_core_context_fails_before_socket(monkeypatch):
    from whaxon.ai.providers.backends.base import BackendError
    from whaxon.ai.providers.backends.ollama import OllamaBackend

    def forbidden_socket(*_args, **_kwargs):
        raise AssertionError("unauthorized local prompt must not create a socket")

    monkeypatch.setattr("socket.socket", forbidden_socket)
    backend = OllamaBackend("fixture-model", host="http://127.0.0.1:11434")
    with pytest.raises(BackendError, match=r"requires broker authorization|requires broker"):
        backend.chat([{"role": "user", "content": "sensitive prompt"}])


def test_ollama_availability_does_not_probe_loopback_without_broker(monkeypatch):
    from whaxon.ai.providers.backends.ollama import OllamaBackend

    def forbidden_socket(*_args, **_kwargs):
        raise AssertionError("health check must not open a direct loopback socket")

    monkeypatch.setattr("socket.socket", forbidden_socket)
    ok, reason = OllamaBackend("fixture-model").available()
    assert ok is False
    assert "approved broker context" in reason


def test_provider_revalidation_reloads_scope_changed_by_another_core(tmp_path):
    core, task, request, _claim, _manifest = _core_with_approved_task(
        tmp_path, approve=True,
    )
    assert core.store.mark_workflow_dispatch_started(
        "plan", task._attempt_id, approval_required=True,
    )
    claims = core.derive_provider_capability_claims(
        task, request, "test-broker", "provider-egress",
    )
    assert core.revalidate_provider_capability(claims)

    (tmp_path / "scope.json").write_text(json.dumps({
        "engagement": "revoked scope",
        "enabled": True,
        "in_scope": ["other.example.test"],
        "out_of_scope": [],
        "notes": "",
    }), encoding="utf-8")
    # A second Core observes the updated shared file, while the issuer Core's
    # cached ScopeManager would remain stale unless revalidation reloads it.
    observer = Core(tmp_path)
    assert observer.scope.summary()["in_scope"] == ["other.example.test"]
    assert core.revalidate_provider_capability(claims) is False
