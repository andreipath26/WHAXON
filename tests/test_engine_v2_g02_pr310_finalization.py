from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
from unittest.mock import MagicMock

import pytest

from whaxon.core.port_filter import (
    PortIsolationViolation,
    extract_argv_ports,
    extract_target_port,
    validate_execution_port_tuple,
)
from whaxon.core.provider_authorization import (
    ProviderCapabilityAuthority,
    SqliteCapabilityNonceStore,
)
from whaxon.core.provider_egress_broker import ProviderEgressBroker
from whaxon.core.runner import Runner
from whaxon.core.store import JobStore
from whaxon.core.workflow import WorkflowPlan, WorkflowTask


def test_port_extraction_and_isolation():
    assert extract_target_port("http://target.example.org") == 80
    assert extract_target_port("https://target.example.org") == 443
    assert extract_target_port("https://target.example.org:8443") == 8443
    assert extract_target_port("192.168.1.50:8080") == 8080
    assert extract_target_port("192.168.1.50") is None

    assert extract_argv_ports(["-p", "80,443", "--target", "foo"]) == [80, 443]
    assert extract_argv_ports(["--port=8080"]) == [8080]
    assert extract_argv_ports(["-p8443"]) == [8443]
    assert extract_argv_ports(["-s", "22"]) == [22]

    # Valid matching target and argv
    assert validate_execution_port_tuple("https://target.org:443", ["-p", "443"]) == 443
    assert validate_execution_port_tuple("http://target.org", []) == 80

    # Port mismatch between target and argv flag raises PortIsolationViolation
    with pytest.raises(PortIsolationViolation, match="port-level isolation violation"):
        validate_execution_port_tuple("https://target.org:443", ["-p", "8080"])

    with pytest.raises(PortIsolationViolation, match="port-level isolation violation"):
        validate_execution_port_tuple("https://target.org:443", ["-p", "1-65535"])

    # Disallowed port
    with pytest.raises(PortIsolationViolation, match="not in approved ports"):
        validate_execution_port_tuple("https://target.org:443", allowed_ports={8080})


def test_auth_epoch_serialization_and_revocation(tmp_path):
    db_path = tmp_path / "store.db"
    store = JobStore(db_path)

    plan_id = "test-plan-1"
    # Create plan and task
    task = WorkflowTask(
        id="task-1",
        capability_id="cap-1",
        target="127.0.0.1:8080",
        inputs={"provider_origin": "http://127.0.0.1:8080"},
        permissions=("net_admin",),
        impact="moderate",
        timeout_s=30.0,
    )
    store.create_mission("m-1", "test mission 1")
    plan = WorkflowPlan(mission_id="m-1", tasks=(task,))
    store.save_workflow_plan(plan_id, plan)

    # Initial epoch
    epoch_info = store.get_workflow_auth_epoch(plan_id)
    assert epoch_info["auth_epoch"] == 1
    assert epoch_info["revocation_in_flight"] == 0
    assert store.verify_workflow_auth_epoch(plan_id, 1) is True
    assert store.verify_workflow_auth_epoch(plan_id, 2) is False

    # Grant approval
    approval_id = "appr-1"
    granted = store.grant_workflow_approval(
        plan_id=plan_id,
        task_key="task-1",
        approval_id=approval_id,
        actor="operator@whaxon",
        expires_at=time.time() + 300,
    )
    assert granted is True
    assert store.has_valid_workflow_approval(plan_id, "task-1") is True

    # Revoke approval
    revoked = store.revoke_workflow_approval(plan_id, approval_id, actor="operator@whaxon")
    assert revoked is True

    # After revocation: epoch incremented, approval is invalid
    epoch_info_after = store.get_workflow_auth_epoch(plan_id)
    assert epoch_info_after["auth_epoch"] == 2
    assert epoch_info_after["revocation_in_flight"] == 0

    # verify_workflow_auth_epoch with previous epoch 1 fails closed
    assert store.verify_workflow_auth_epoch(plan_id, 1) is False
    assert store.verify_workflow_auth_epoch(plan_id, 2) is True
    assert store.has_valid_workflow_approval(plan_id, "task-1") is False


def test_concurrent_revocation_in_flight_fails_closed(tmp_path):
    db_path = tmp_path / "store.db"
    store = JobStore(db_path)
    plan_id = "test-plan-concurrent"

    task = WorkflowTask(
        id="task-c",
        capability_id="cap-c",
        target="127.0.0.1:8080",
        inputs={},
        permissions=(),
        impact="low",
        timeout_s=30.0,
    )
    store.create_mission("m-c", "test mission c")
    plan = WorkflowPlan(mission_id="m-c", tasks=(task,))
    store.save_workflow_plan(plan_id, plan)

    # Simulate revocation in flight
    with store._lock:
        c = store._conn()
        try:
            c.execute(
                "INSERT INTO workflow_auth_epochs (plan_id, auth_epoch, revocation_in_flight, updated_at) "
                "VALUES (?, 1, 1, ?)",
                (plan_id, time.time()),
            )
        finally:
            c.close()

    # When revocation is in flight:
    # 1. verify_workflow_auth_epoch fails closed
    assert store.verify_workflow_auth_epoch(plan_id, 1) is False
    # 2. has_valid_workflow_approval fails closed
    assert store.has_valid_workflow_approval(plan_id, "task-c") is False
    # 3. workflow_execution_stop_reason returns approval_revoked
    assert store.workflow_execution_stop_reason(plan_id) == "approval_revoked"
    # 4. grant_workflow_approval fails closed
    with pytest.raises(ValueError, match="revocation in flight"):
        store.grant_workflow_approval(
            plan_id, "task-c", "appr-new", "actor", expires_at=time.time() + 100,
        )


def test_provider_egress_broker_connection_termination(tmp_path):
    authority = ProviderCapabilityAuthority(
        b"x" * 32, issuer="test-issuer", audience="test-aud",
    )
    nonce_store = SqliteCapabilityNonceStore(tmp_path / "nonces.db")
    broker = ProviderEgressBroker(
        str(tmp_path / "broker.sock"),
        authority=authority,
        nonce_store=nonce_store,
        revalidate=lambda _: True,
        grant_resolver=lambda *_: None,  # type: ignore[arg-type]
    )

    s1, s2 = socket.socketpair()
    try:
        plan_id = "test-plan-conn"
        broker.register_socket(plan_id, s1)
        assert len(broker._active_sockets.get(plan_id, set())) == 1

        # Terminating connections immediately shuts down & closes active sockets
        closed = ProviderEgressBroker.terminate_all_connections(plan_id)
        assert closed == 1
        assert len(broker._active_sockets.get(plan_id, set())) == 0

        # Socket s1 is closed (fileno is -1)
        assert s1.fileno() == -1
    finally:
        s2.close()


def test_runner_process_tree_termination():
    runner = Runner(bus=MagicMock())
    # Spawn a sleeping subshell process in a new session
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        start_new_session=(os.name == "posix"),
    )
    job_id = "test-job-proc"
    runner._procs[job_id] = proc  # type: ignore[assignment]

    try:
        assert proc.poll() is None
        terminated = runner.terminate_plan_processes([job_id])
        assert terminated == 1
        time.sleep(0.1)
        # Process was killed with SIGKILL
        assert proc.poll() is not None
        if os.name == "posix":
            assert proc.poll() in (-signal.SIGKILL, 137)
    finally:
        if proc.poll() is None:
            proc.kill()
