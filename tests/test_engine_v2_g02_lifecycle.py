"""G02 lifecycle tests for revocable authorization during active execution."""
from __future__ import annotations

import asyncio
import time

from whaxon.core.scheduler import WorkflowScheduler
from whaxon.core.store import JobStore
from whaxon.core.workflow import WorkflowPlan, WorkflowTask


def test_revoking_approval_cancels_active_provider_and_blocks_dependents(tmp_path):
    async def scenario():
        store = JobStore(tmp_path / "active-approval-revocation.db")
        store.create_mission("mission", "active approval revocation")
        plan = WorkflowPlan("mission", (
            WorkflowTask(
                "scan", "fixture.network_scan", "192.0.2.10",
                permissions=("network.scan",), impact="moderate",
            ),
            WorkflowTask(
                "report", "fixture.report", "192.0.2.10",
                depends_on=("scan",), impact="read_only",
            ),
        ))
        store.save_workflow_plan("plan", plan)
        store.grant_workflow_approval(
            "plan", "scan", "approval", "operator",
            expires_at=time.time() + 300,
        )

        provider_started = asyncio.Event()
        provider_cancelled = asyncio.Event()
        dispatched = []

        def authorize(task):
            if task.id == "scan":
                object.__setattr__(task, "_workflow_approval_required", True)
                return store.has_valid_workflow_approval("plan", "scan") is True
            return True

        async def dispatch(task):
            dispatched.append(task.id)
            if task.id == "scan":
                provider_started.set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    provider_cancelled.set()
                    raise
            return {"ok": True}

        execution = asyncio.create_task(WorkflowScheduler(
            store, authorize=authorize, dispatch=dispatch,
        ).run("plan", max_tasks=2, max_attempts=1, max_concurrency=2))

        try:
            await asyncio.wait_for(provider_started.wait(), timeout=3)
            assert store.workflow_execution_stop_reason("plan") is None
            assert store.revoke_workflow_approval(
                "plan", "approval", actor="operator",
            ) is True

            result = await asyncio.wait_for(execution, timeout=4)
            assert provider_cancelled.is_set()
            assert dispatched == ["scan"]
            assert result["outcomes"][0]["status"] == "uncertain"
            attempts = store.list_workflow_attempts("plan")
            assert len(attempts) == 1
            assert attempts[0]["status"] == "uncertain"
            assert store.workflow_execution_stop_reason("plan") == "approval_revoked"
            tasks = {task["id"]: task["status"] for task in store.list_workflow_tasks("plan")}
            assert tasks["scan"] == "uncertain"
            assert tasks["report"] == "pending"
        finally:
            if not execution.done():
                execution.cancel()
                await asyncio.gather(execution, return_exceptions=True)

    asyncio.run(scenario())
