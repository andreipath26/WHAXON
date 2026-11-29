"""G02 lifecycle regressions for approval revocation and cancellation fences."""
from __future__ import annotations

import asyncio
import os
import shlex
import sys
import time
from pathlib import Path

import pytest

from whaxon.core import Core
from whaxon.core.catalog import Tool, ToolCatalog
from whaxon.core.events import EventBus
from whaxon.core.runner import ToolRunner
from whaxon.core.scheduler import WorkflowScheduler
from whaxon.core.scope import ScopeMatch
from whaxon.core.store import JobStore
from whaxon.core.workflow import WorkflowPlan, WorkflowTask


class _AllowScope:
    def check_for_execution(self, target: str) -> ScopeMatch:
        return ScopeMatch(True, "test fixture authorization", "test-fixture")


def _store_with_plan(tmp_path, tasks):
    store = JobStore(tmp_path / "approval-revocation.db")
    store.create_mission("mission", "approval revocation lifecycle")
    store.save_workflow_plan("plan", WorkflowPlan("mission", tasks))
    store.grant_workflow_approval(
        "plan", "scan", "approval", "operator",
        expires_at=time.time() + 300,
    )
    return store


def test_active_revocation_cancels_sibling_workers_and_dependent_tasks(tmp_path):
    async def scenario():
        tasks = (
            WorkflowTask(
                "scan", "fixture.network_scan", "192.0.2.10",
                permissions=("network.scan",), impact="moderate",
            ),
            WorkflowTask(
                "parallel", "fixture.network_scan", "192.0.2.11",
                permissions=("network.scan",), impact="moderate",
            ),
            WorkflowTask(
                "report", "fixture.report", "192.0.2.10",
                depends_on=("scan",), impact="read_only",
            ),
        )
        store = _store_with_plan(tmp_path, tasks)
        started = {task_id: asyncio.Event() for task_id in ("scan", "parallel")}
        cancelled = {task_id: asyncio.Event() for task_id in ("scan", "parallel")}
        dispatched = []

        def authorize(task):
            if task.id == "scan":
                object.__setattr__(task, "_workflow_approval_required", True)
                return store.has_valid_workflow_approval("plan", "scan") is True
            return True

        async def dispatch(task):
            dispatched.append(task.id)
            if task.id in started:
                started[task.id].set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    cancelled[task.id].set()
                    raise
            return {"ok": True}

        execution = asyncio.create_task(WorkflowScheduler(
            store, authorize=authorize, dispatch=dispatch,
        ).run("plan", max_tasks=3, max_attempts=1, max_concurrency=3))

        try:
            await asyncio.wait_for(
                asyncio.gather(*(event.wait() for event in started.values())),
                timeout=3,
            )
            assert store.workflow_execution_stop_reason("plan") is None
            assert store.revoke_workflow_approval(
                "plan", "approval", actor="operator",
            ) is True

            result = await asyncio.wait_for(execution, timeout=4)
            assert all(event.is_set() for event in cancelled.values())
            assert set(dispatched) == {"scan", "parallel"}
            assert all(outcome["status"] == "uncertain" for outcome in result["outcomes"])
            attempts = store.list_workflow_attempts("plan")
            assert len(attempts) == 2
            assert all(attempt["status"] == "uncertain" for attempt in attempts)
            tasks_by_id = {
                task["id"]: task["status"]
                for task in store.list_workflow_tasks("plan")
            }
            assert tasks_by_id == {
                "scan": "uncertain",
                "parallel": "uncertain",
                "report": "cancelled",
            }
            assert store.workflow_execution_stop_reason("plan") == "approval_revoked"
        finally:
            if not execution.done():
                execution.cancel()
                await asyncio.gather(execution, return_exceptions=True)

    asyncio.run(scenario())


def test_approved_sync_dispatch_is_blocked_before_provider_entry(tmp_path):
    async def scenario():
        store = _store_with_plan(tmp_path, (
            WorkflowTask(
                "scan", "fixture.network_scan", "192.0.2.10",
                permissions=("network.scan",), impact="moderate",
            ),
        ))
        invoked = []

        def authorize(task):
            object.__setattr__(task, "_workflow_approval_required", True)
            return store.has_valid_workflow_approval("plan", "scan") is True

        def sync_dispatch(task):
            invoked.append(task.id)
            return {"unsafe": True}

        result = await WorkflowScheduler(
            store, authorize=authorize, dispatch=sync_dispatch,
        ).run("plan", max_tasks=1, max_attempts=1)

        assert invoked == []
        assert result["outcomes"][0]["status"] == "blocked"
        assert "must be async" in store.list_workflow_attempts("plan")[0]["error"]
        assert not [
            event for event in store.list_workflow_events("plan")
            if event["event_type"] == "dispatch_started"
        ]

    asyncio.run(scenario())


def test_approval_revocation_kills_provider_process_group(tmp_path):
    if os.name != "posix" or not Path("/proc").exists():
        pytest.skip("process-group assertion requires POSIX /proc")

    async def scenario():
        child_pid_file = tmp_path / "child.pid"
        code = (
            "import subprocess,sys,time; "
            "child=subprocess.Popen([sys.executable,'-c',"
            "'import time; time.sleep(30)']); "
            f"open({str(child_pid_file)!r},'w').write(str(child.pid)); "
            "time.sleep(30)"
        )
        tool = Tool(
            id="slow", name="Slow fixture", category="test",
            binary=sys.executable, args="-c " + shlex.quote(code),
        )
        catalog = ToolCatalog(EventBus(), tmp_path / "catalog.json")
        catalog._tools = {"slow": tool}
        runner = ToolRunner(EventBus(), catalog=catalog, scope=_AllowScope())
        runner._sandbox_tool_argv = lambda argv, _target: list(argv)
        store = _store_with_plan(tmp_path, (
            WorkflowTask(
                "scan", "fixture.network_scan", "192.0.2.10",
                permissions=("network.scan",), impact="moderate",
            ),
        ))

        def authorize(task):
            object.__setattr__(task, "_workflow_approval_required", True)
            return store.has_valid_workflow_approval("plan", "scan") is True

        async def dispatch(task):
            return await runner.run_tool(
                "slow", "ignored",
                job_id=task._provider_execution_id,
                timeout_s=30,
            )

        execution = asyncio.create_task(WorkflowScheduler(
            store, authorize=authorize, dispatch=dispatch,
        ).run("plan", max_tasks=1, max_attempts=1))
        try:
            deadline = asyncio.get_running_loop().time() + 5
            while asyncio.get_running_loop().time() < deadline:
                if runner._procs and child_pid_file.exists():
                    break
                await asyncio.sleep(0.02)
            assert runner._procs, "provider subprocess did not start"
            assert child_pid_file.exists(), "provider child process did not start"
            process = next(iter(runner._procs.values()))
            child_pid = int(child_pid_file.read_text())
            assert process.returncode is None

            assert store.revoke_workflow_approval(
                "plan", "approval", actor="operator",
            ) is True
            result = await asyncio.wait_for(execution, timeout=5)

            assert result["outcomes"][0]["status"] == "uncertain"
            assert process.returncode is not None
            assert not runner._procs

            def child_is_running():
                try:
                    stat = Path(f"/proc/{child_pid}/stat").read_text()
                except FileNotFoundError:
                    return False
                state = stat.rsplit(")", 1)[-1].strip().split(" ", 1)[0]
                return state != "Z"

            deadline = asyncio.get_running_loop().time() + 3
            while child_is_running() and asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(0.02)
            assert not child_is_running(), "revocation left provider child process running"
        finally:
            if not execution.done():
                execution.cancel()
                await asyncio.gather(execution, return_exceptions=True)

    asyncio.run(scenario())



def test_active_revocation_cascades_to_source_linked_child_plan(tmp_path):
    core = Core(tmp_path)
    core.create_mission("mission", "approval revocation descendant propagation")
    core.save_workflow_plan(
        "plan",
        WorkflowPlan("mission", (
            WorkflowTask(
                "scan", "fixture.network_scan", "192.0.2.10",
                permissions=("network.scan",), impact="moderate",
            ),
        )),
    )
    core.save_workflow_plan(
        "child",
        WorkflowPlan(
            "mission",
            (WorkflowTask("followup", "fixture.report", "192.0.2.10"),),
            metadata={"source_plan": "plan"},
        ),
    )
    core.store.grant_workflow_approval(
        "plan", "scan", "approval", "operator",
        expires_at=time.time() + 300,
    )
    claim = core.store.claim_ready_workflow_task("plan", "worker")
    assert claim is not None
    assert core.store.mark_workflow_dispatch_started(
        "plan", claim["attempt_id"],
        provider_execution_id=claim["attempt_id"],
        approval_required=True,
    )

    assert core.revoke_workflow_approval(
        "plan", "approval", actor="operator",
    ) is True

    parent = core.store.get_workflow_plan("plan")
    child = core.store.get_workflow_plan("child")
    assert parent["status"] == "cancel_requested"
    assert child["status"] == "cancel_requested"
    assert core.store.list_workflow_tasks("child")[0]["status"] == "cancelled"
