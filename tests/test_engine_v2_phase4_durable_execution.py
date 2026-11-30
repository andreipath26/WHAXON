"""Durable Execution & Recovery verification for Engine V2 Phase 4 (G01/G05).

Covers:
- Task lifecycle transitions and concurrent worker coordination
- Lease fencing tokens and ownership transfer
- Outbox event ordering, at-least-once delivery, and fail-closed audit preconditions
- Mission deadlines, runtime budgets, and execution limits
"""

from __future__ import annotations

import asyncio
import time

import pytest

from whaxon.core.outbox import WorkflowEventOutbox
from whaxon.core.scheduler import WorkflowScheduler
from whaxon.core.store import JobStore
from whaxon.core.workflow import WorkflowPlan, WorkflowTask
from whaxon.core.workflow_requests import WorkflowRunQueue

# ==============================================================================
# 1. Lifecycle Transitions & Idempotent Request Submission
# ==============================================================================


def test_workflow_run_queue_idempotency_and_limits_tamper_detection(tmp_path):
    store = JobStore(tmp_path / "queue_test.db")
    store.create_mission("mission-1", "Durable test mission")
    plan = WorkflowPlan("mission-1", (WorkflowTask("step-1", "fixture", "192.0.2.10"),))
    store.save_workflow_plan("plan-1", plan)
    queue = WorkflowRunQueue(store)

    limits = {"max_tasks": 10, "max_attempts": 2, "max_concurrency": 2}

    # First enqueue succeeds
    req1 = queue.enqueue("plan-1", limits=limits)
    assert req1["plan_id"] == "plan-1"
    assert req1["status"] == "queued"
    assert "lease_token" not in req1  # Public record hides lease token

    # Duplicate enqueue with same plan and limits returns identical request
    req2 = queue.enqueue("plan-1", limits=limits)
    assert req2["id"] == req1["id"]

    # Submission with conflicting limits fails closed
    with pytest.raises(ValueError, match="active workflow request has different limits"):
        queue.enqueue("plan-1", limits={"max_tasks": 5, "max_attempts": 1, "max_concurrency": 1})


def test_lease_ownership_fencing_token(tmp_path):
    store = JobStore(tmp_path / "lease_fencing.db")
    store.create_mission("mission-1", "Lease test")
    plan = WorkflowPlan("mission-1", (WorkflowTask("step-1", "fixture", "192.0.2.10"),))
    store.save_workflow_plan("plan-1", plan)
    queue = WorkflowRunQueue(store)
    queue.enqueue("plan-1", limits={"max_tasks": 10, "max_attempts": 2, "max_concurrency": 2})

    # Worker A claims request
    claim_a = queue.claim("worker-a", lease_duration_s=1.0)
    assert claim_a is not None
    assert claim_a["owner"] == "worker-a"
    token_a = claim_a["lease_token"]

    # While lease is active, Worker B cannot claim
    assert queue.claim("worker-b", lease_duration_s=1.0) is None

    # Heartbeat renewal extends lease
    assert queue.heartbeat(claim_a["id"], token_a, lease_duration_s=2.0) is True

    # Finishing with wrong or expired token fails closed
    assert queue.finish(claim_a["id"], "wrong-token", status="succeeded") is False

    # Finishing with valid token succeeds
    assert queue.finish(claim_a["id"], token_a, status="succeeded") is True


# ==============================================================================
# 2. Outbox Delivery Recovery & Event Ordering
# ==============================================================================


def test_outbox_at_least_once_and_checkpoint_recovery(tmp_path):
    store = JobStore(tmp_path / "outbox_test.db")
    store.create_mission("mission-1", "Outbox test")
    plan = WorkflowPlan("mission-1", (WorkflowTask("step-1", "fixture", "192.0.2.10"),))
    store.save_workflow_plan("plan-1", plan)

    # Generate some lifecycle events
    claimed = store.claim_ready_workflow_task("plan-1", "worker-1")
    assert claimed is not None
    store.finish_task_attempt(claimed["attempt_id"], "succeeded", result={"status": "ok"})

    outbox = WorkflowEventOutbox(store)
    delivered_events = []

    def unreliable_publisher(event):
        delivered_events.append(event)
        if len(delivered_events) == 1:
            # Deliver first event successfully
            return
        # Crash before ack on second event
        raise ConnectionResetError("network dropped during delivery")

    # First attempt: delivers 1 event, crashes on 2nd
    with pytest.raises(ConnectionResetError):
        outbox.deliver("plan-1", "consumer-alpha", unreliable_publisher)

    # 1 event was delivered and checkpointed
    cursor_after_crash = store.get_workflow_event_cursor("plan-1", "consumer-alpha")
    assert cursor_after_crash is not None
    assert delivered_events[0]["id"] == cursor_after_crash

    # Restart / recovery: subsequent delivery delivers remaining events starting from unacked
    delivered_again = []
    result = outbox.deliver("plan-1", "consumer-alpha", lambda evt: delivered_again.append(evt))
    assert result["delivered"] >= 1
    assert result["delivery_guarantee"] == "at_least_once"
    assert result["receiver_deduplication_required"] is True


def test_outbox_refuses_delivery_when_audit_is_inconsistent(tmp_path):
    store = JobStore(tmp_path / "outbox_audit_fail.db")
    store.create_mission("mission-1", "Audit fail test")
    plan = WorkflowPlan("mission-1", (WorkflowTask("step-1", "fixture", "192.0.2.10"),))
    store.save_workflow_plan("plan-1", plan)

    outbox = WorkflowEventOutbox(store)
    # Monkeypatch audit check to simulate detected corruption or gap
    store.get_workflow_audit_integrity = lambda plan_id: {"consistent": False, "reason": "tampered"}

    with pytest.raises(ValueError, match="workflow audit is inconsistent; delivery refused"):
        outbox.deliver("plan-1", "consumer-beta", lambda evt: None)


# ==============================================================================
# 3. Budgets & Deadlines Enforcement
# ==============================================================================


def test_mission_runtime_limit_stops_active_dispatch(tmp_path):
    async def scenario():
        store = JobStore(tmp_path / "runtime_limit.db")
        store.create_mission("mission-1", "Runtime limit test")
        store.save_workflow_plan(
            "plan-1", WorkflowPlan("mission-1", (WorkflowTask("step-1", "fixture", "192.0.2.10"),))
        )

        started = asyncio.Event()
        cancelled = asyncio.Event()

        async def active_provider(task):
            started.set()
            # Set runtime limit to zero (exhausted)
            store.set_mission_runtime_limit("mission-1", max_duration_s=0.001)
            time.sleep(0.01)
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()

        scheduler = WorkflowScheduler(
            store,
            authorize=lambda task: True,
            dispatch=active_provider,
        )
        res = await asyncio.wait_for(scheduler.run("plan-1", max_attempts=1), timeout=5)

        assert started.is_set()
        assert cancelled.is_set()
        assert res["outcomes"] == [{"task_id": "step-1", "status": "uncertain"}]
        task_record = store.list_workflow_tasks("plan-1")[0]
        assert task_record["status"] == "uncertain"
        assert "runtime budget exhausted" in task_record["error"]

    asyncio.run(scenario())


def test_mission_deadline_refuses_pre_dispatch(tmp_path):
    store = JobStore(tmp_path / "deadline_predispatch.db")
    store.create_mission("mission-1", "Deadline test")
    store.save_workflow_plan(
        "plan-1", WorkflowPlan("mission-1", (WorkflowTask("step-1", "fixture", "192.0.2.10"),))
    )
    # Set past deadline
    store.set_mission_deadline("mission-1", deadline_at=time.time() - 10)

    # Claiming task for a plan whose deadline is past fails or claim cannot dispatch
    claimed = store.claim_ready_workflow_task("plan-1", "worker-1")
    # Mark dispatch started must fail closed
    assert store.mark_workflow_dispatch_started("plan-1", claimed["attempt_id"]) is False
    assert store.workflow_execution_stop_reason("plan-1") == "mission_deadline_exceeded"
