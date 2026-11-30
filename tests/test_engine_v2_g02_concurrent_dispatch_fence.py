"""G02 stress regression for the shared authorization-to-dispatch fence."""
from __future__ import annotations

import asyncio
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

from whaxon.core import Core
from whaxon.core.capabilities import CapabilityManifest
from whaxon.core.workflow import WorkflowPlan, WorkflowTask


class _BoundFixtureProvider:
    def __init__(self, manifest: CapabilityManifest) -> None:
        self.manifest = manifest

    def resolve_task(self, _task, *, require_installed: bool):
        assert require_installed is True
        return SimpleNamespace(manifest=self.manifest)

    def manifest_for(self, capability_id: str) -> CapabilityManifest:
        assert capability_id == self.manifest.capability_id
        return self.manifest

    def plan_binding_valid(self, _task, _metadata: dict) -> bool:
        return True


def test_parallel_workers_cannot_dispatch_after_concurrent_approval_revocation(
    tmp_path, monkeypatch,
):
    """Pause many workers after shared V2 auth, revoke consent, then release."""
    task_count = 24
    core = Core(tmp_path)
    core.create_mission("mission", "G02 concurrent dispatch revocation fence")
    core.configure_mission_execution_limits(
        "mission", max_total_attempts=task_count, max_concurrency=task_count,
    )
    manifest = CapabilityManifest(
        capability_id="fixture.concurrent_network",
        provider_id="fixture.concurrent_authorization",
        provider_version="1.0.0",
        transports=("local_process",),
        target_types=("ip",),
        permissions=("network.scan",),
        impact="low",
    )
    tasks = tuple(
        WorkflowTask(
            f"task-{index}", manifest.capability_id, "127.0.0.1",
            permissions=manifest.permissions, impact=manifest.impact,
        )
        for index in range(task_count)
    )
    core.save_workflow_plan("plan", WorkflowPlan("mission", tasks))
    core.providers = _BoundFixtureProvider(manifest)

    approval_ids = {}
    for task in tasks:
        approval_id = f"approval-{task.id}"
        assert core.grant_workflow_approval(
            "plan", task.id, approval_id, "operator",
            expires_at=time.time() + 3600,
        )
        approval_ids[task.id] = approval_id

    # Assert the fixture starts with actual current scope + exact plan-bound
    # approval authorization through the production Core service.
    assert all(core.authorize_workflow_task_for_plan("plan", task) for task in tasks)

    original_authorize = core.authorize_workflow_task_for_plan
    # The durable scheduler currently permits four active workers. Keep all
    # 24 tasks competing in the run and synchronize every active worker.
    barrier_participants = 4
    calls = Counter()
    second_pass_count = 0
    calls_lock = threading.Lock()
    enough_dispatch_checks_passed = threading.Event()
    allow_workers_to_continue = threading.Event()

    def pause_after_shared_authorization(plan_id, task):
        nonlocal second_pass_count
        authorized = original_authorize(plan_id, task)
        if not authorized:
            return False
        with calls_lock:
            calls[task.id] += 1
            second_passes = calls[task.id] == 2
            if second_passes:
                second_pass_count += 1
                if second_pass_count >= barrier_participants:
                    enough_dispatch_checks_passed.set()
        if second_passes and not allow_workers_to_continue.wait(timeout=45):
            raise TimeoutError("test did not release authorization barrier")
        return authorized

    monkeypatch.setattr(
        core, "authorize_workflow_task_for_plan", pause_after_shared_authorization,
    )
    dispatches = []

    async def dispatch(task):
        dispatches.append(task.id)
        return {"executed": task.id}

    with ThreadPoolExecutor(max_workers=1) as scheduler_pool:
        run = scheduler_pool.submit(lambda: asyncio.run(
            core.run_workflow_plan(
                "plan", dispatch=dispatch,
                max_tasks=task_count, max_attempts=1,
                max_concurrency=task_count,
            )
        ))
        try:
            assert enough_dispatch_checks_passed.wait(timeout=45), (
                f"fewer than {barrier_participants} workers reached the shared "
                f"authorization boundary; observed {second_pass_count}"
            )
            with calls_lock:
                assert sum(calls[task.id] == 2 for task in tasks) >= barrier_participants

            # Revoke every task's exact operator grant while every scheduler
            # worker is paused after its second authorization pass and before
            # the durable dispatch marker can commit.
            for approval_id in approval_ids.values():
                assert core.revoke_workflow_approval(
                    "plan", approval_id, actor="operator",
                )
        finally:
            allow_workers_to_continue.set()
        result = run.result(timeout=30)

    assert dispatches == []
    assert result["complete"] is True
    assert len(result["outcomes"]) == task_count
    assert all(item["status"] == "blocked" for item in result["outcomes"])
    assert all(
        approval["revoked_at"] is not None
        for approval in core.store.list_workflow_approvals("plan")
    )
    assert not [
        event for event in core.store.list_workflow_events("plan")
        if event["event_type"] == "dispatch_started"
    ]
