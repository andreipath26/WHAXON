"""Cross-client V2 request state is shared and remains worker-owned."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from textual.widgets import Button, DataTable, Static

from whaxon.core import Core
from whaxon.core.workflow import WorkflowPlan, WorkflowTask
from whaxon.interfaces.tui.app import WhaxonApp
from whaxon.interfaces.tui.screens.workflows import WorkflowScreen
from whaxon.interfaces.web.server import AsyncRunner, JobRegistry, create_app


def test_tui_approved_run_is_observed_by_api_and_cancelled_by_cli(
    tmp_path,
    monkeypatch,
):
    async def run_scenario():
        """Exercise TUI create/approve/submit, API observation, CLI cancel, TUI refresh."""
        app = WhaxonApp(data_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            tui_core = app.core
            tui_core.create_mission("mission-parity", "review authorized fixture")
            plan = WorkflowPlan(
                "mission-parity", (WorkflowTask("scan", "tool.nmap", "192.0.2.10"),)
            )
            tui_core.save_workflow_plan("plan-parity", plan)

            screen = WorkflowScreen()
            app.push_screen(screen)
            await pilot.pause()

            missions = screen.query_one("#workflow-missions", DataTable)
            missions.focus()
            missions.move_cursor(row=0)
            await pilot.press("enter")
            await pilot.pause()

            plans = screen.query_one("#workflow-plans", DataTable)
            plans.focus()
            plans.move_cursor(row=0)
            await pilot.press("enter")
            await pilot.pause()

            tasks = screen.query_one("#workflow-tasks", DataTable)
            tasks.focus()
            tasks.move_cursor(row=0)
            await pilot.press("enter")
            await pilot.pause()

            screen._approve_task()
            assert tui_core.workflow_approvals("plan-parity")[0]["task_key"] == "scan"
            assert screen.query_one("#workflow-submit", Button).disabled is False
            monkeypatch.setattr(
                tui_core,
                "authorize_workflow_task_for_plan",
                lambda *_: True,
            )

            async def forbidden_drain(**_kwargs):
                raise AssertionError("TUI must not drain provider work inline")

            monkeypatch.setattr(tui_core, "drain_workflow_run_requests", forbidden_drain)
            await screen._submit_plan().wait()
            run_id = screen.run_request_id
            assert run_id
            assert tui_core.workflow_run_request(run_id)["status"] == "queued"

            # A separate API Core instance observes the same durable TUI intent.
            api_core = Core(data_dir=tmp_path)
            api_app = create_app(api_core, JobRegistry(api_core), AsyncRunner(api_core))
            api_app.config["TESTING"] = True
            client = api_app.test_client()
            snapshot_response = client.get(
                f"/api/v2/workflow-runs/{run_id}/snapshot",
            )
            assert snapshot_response.status_code == 200
            snapshot = snapshot_response.get_json()
            assert snapshot["request"]["id"] == run_id
            assert snapshot["request"]["status"] == "queued"
            assert snapshot["automatic_uncertain_replay"] is False
            assert "lease_token" not in snapshot["request"]

            # The headless CLI cancels the request through the same persisted service.
            cli_args = [
                "--data-dir",
                str(tmp_path),
                "plan",
                "cancel-request",
                "--id",
                run_id,
            ]
            cli_process = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "import sys; "
                        "from whaxon.interfaces.cli import workflow_cmd; "
                        "raise SystemExit(workflow_cmd.main(sys.argv[1:]))"
                    ),
                    *cli_args,
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            assert cli_process.returncode == 0, cli_process.stderr
            cli_state = json.loads(cli_process.stdout)
            assert cli_state["run_request_id"] == run_id
            assert cli_state["cancellation_requested"] is True
            assert cli_state["external_effects_stopped"] is False
            assert cli_state["request"]["id"] == run_id
            assert cli_state["request"]["status"] == "cancelled"

            # API and TUI reconnect/observe the terminal state without a worker effect.
            cancelled = client.get(
                f"/api/v2/workflow-runs/{run_id}/snapshot",
            )
            assert cancelled.status_code == 200
            assert cancelled.get_json()["request"]["status"] == "cancelled"
            screen._refresh_request_status()
            status_text = str(screen.query_one("#workflow-status", Static).content)
            assert f"Request {run_id}: cancelled" in status_text
            assert screen.query_one("#workflow-cancel", Button).disabled is True
            assert tui_core.workflow_run_request(run_id)["status"] == "cancelled"
            assert tui_core.store.list_workflow_attempts("plan-parity") == []

    def run_in_fresh_loop_thread():
        asyncio.run(run_scenario())

    with ThreadPoolExecutor(max_workers=1) as executor:
        executor.submit(run_in_fresh_loop_thread).result()


def _run_cli(tmp_path, *args):
    return subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; "
                "from whaxon.interfaces.cli import workflow_cmd; "
                "raise SystemExit(workflow_cmd.main(sys.argv[1:]))"
            ),
            "--data-dir",
            str(tmp_path),
            *args,
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def test_cli_submitted_run_is_observed_by_api_and_cancelled_by_api(tmp_path):
    plan_file = tmp_path / "plan_cli.json"
    task = WorkflowTask("scan", "tool.nmap", "192.0.2.10")
    plan = WorkflowPlan("m-cli", (task,))
    plan_file.write_text(json.dumps(plan.to_dict()), encoding="utf-8")

    cli_m = _run_cli(tmp_path, "mission", "create", "--id", "m-cli", "--objective", "cli objective")
    assert cli_m.returncode == 0, cli_m.stderr

    cli_p = _run_cli(tmp_path, "plan", "save", "--id", "p-cli", "--file", str(plan_file))
    assert cli_p.returncode == 0, cli_p.stderr

    cli_app = _run_cli(
        tmp_path,
        "plan",
        "approval",
        "grant",
        "--id",
        "p-cli",
        "--task",
        "scan",
        "--approval-id",
        "app-cli-1",
        "--actor",
        "operator",
        "--expires-at",
        str(time.time() + 3600),
    )
    assert cli_app.returncode == 0, cli_app.stderr

    cli_sub = _run_cli(tmp_path, "plan", "submit-run", "--id", "p-cli")
    assert cli_sub.returncode == 0, cli_sub.stderr
    run_state = json.loads(cli_sub.stdout)
    run_id = run_state["run_request_id"]
    assert run_state["request_status"] == "queued"

    # API observes active run in queue summary and snapshot
    api_core = Core(data_dir=tmp_path)
    api_app = create_app(api_core, JobRegistry(api_core), AsyncRunner(api_core))
    api_app.config["TESTING"] = True
    client = api_app.test_client()

    summary_res = client.get("/api/v2/workflow-runs/summary")
    assert summary_res.status_code == 200
    summary = summary_res.get_json()
    active_ids = [r["id"] for r in summary.get("active_requests", [])]
    assert run_id in active_ids

    snap_res = client.get(f"/api/v2/workflow-runs/{run_id}/snapshot")
    assert snap_res.status_code == 200
    assert snap_res.get_json()["request"]["status"] == "queued"

    # API cancels request
    cancel_res = client.post(f"/api/v2/workflow-runs/{run_id}/cancel")
    assert cancel_res.status_code == 200
    cancel_json = cancel_res.get_json()
    assert cancel_json["cancellation_requested"] is True

    # CLI inspects run-snapshot and confirms terminal cancelled state
    cli_snap = _run_cli(tmp_path, "plan", "run-snapshot", "--id", run_id)
    assert cli_snap.returncode == 0, cli_snap.stderr
    assert json.loads(cli_snap.stdout)["request"]["status"] == "cancelled"


def test_cross_client_uncertainty_reconciliation_parity(tmp_path):
    core = Core(tmp_path)
    core.create_mission("m-recon", "reconciliation parity test")
    core.save_workflow_plan(
        "p-recon", WorkflowPlan("m-recon", (WorkflowTask("t1", "tool.nmap", "192.0.2.10"),))
    )
    core.grant_workflow_approval(
        "p-recon", "t1", "app-recon", "operator", expires_at=time.time() + 3600
    )
    req = core.enqueue_workflow_run("p-recon")
    claim = core.workflow_requests.claim("worker-recon")
    tclaim = core.store.claim_ready_workflow_task("p-recon", "worker-recon", max_attempts=3)
    attempt_id = tclaim["attempt_id"]
    core.store.mark_workflow_dispatch_started("p-recon", attempt_id)
    core.store.finish_task_attempt(attempt_id, "uncertain", error="worker crashed during probe")
    core.workflow_requests.finish(
        req["id"], claim["lease_token"], status="uncertain", error="worker lost"
    )

    # CLI identifies uncertain attempt in reconciliation report
    cli_rep = _run_cli(tmp_path, "plan", "reconciliation-report", "--id", "p-recon")
    assert cli_rep.returncode == 0, cli_rep.stderr
    rep_data = json.loads(cli_rep.stdout)
    assert len(rep_data) == 1
    assert rep_data[0]["attempt_id"] == attempt_id

    # CLI operator records manual disposition: verified no effect
    cli_resolve = _run_cli(
        tmp_path,
        "plan",
        "resolve-attempt",
        "--id",
        "p-recon",
        "--attempt-id",
        attempt_id,
        "--disposition",
        "no_effect_verified",
        "--actor",
        "sec-lead",
        "--evidence-ref",
        "case://recon/101",
        "--note",
        "verified no packet reached destination",
    )
    assert cli_resolve.returncode == 0, cli_resolve.stderr
    resolved = json.loads(cli_resolve.stdout)
    assert resolved["task_status"] == "failed"
    assert resolved["task_retryable"] is True
    assert resolved["automatic_replay"] is False

    # API observes reconciliation: attempt has operator resolution and no manual reconciliation pending
    api_core = Core(data_dir=tmp_path)
    api_app = create_app(api_core, JobRegistry(api_core), AsyncRunner(api_core))
    api_app.config["TESTING"] = True
    client = api_app.test_client()

    api_recon = client.get("/api/v2/workflows/p-recon/reconciliation").get_json()
    assert len(api_recon) == 1
    assert api_recon[0]["manual_reconciliation_required"] is False
    assert api_recon[0]["operator_resolution"]["disposition"] == "no_effect_verified"
    assert api_recon[0]["operator_resolution"]["evidence_ref"] == "case://recon/101"
    assert api_recon[0]["operator_resolution"]["actor_claimed"] == "sec-lead"

    progress = client.get("/api/v2/workflows/p-recon/progress").get_json()
    assert progress["counts"]["failed"] == 1


def test_cross_client_event_inbox_and_checkpoint_parity(tmp_path):
    core = Core(tmp_path)
    core.create_mission("m-evt", "event parity")
    core.save_workflow_plan(
        "p-evt", WorkflowPlan("m-evt", (WorkflowTask("t1", "tool.nmap", "192.0.2.10"),))
    )
    core.grant_workflow_approval(
        "p-evt", "t1", "app-evt", "operator", expires_at=time.time() + 3600
    )

    # CLI checks consumer event inbox
    inbox = _run_cli(tmp_path, "plan", "event-inbox", "--id", "p-evt", "--consumer", "worker-audit")
    assert inbox.returncode == 0, inbox.stderr
    events = json.loads(inbox.stdout)
    assert len(events) > 0
    last_event_id = events[-1]["id"]

    # API acknowledges up to last_event_id
    api_core = Core(data_dir=tmp_path)
    api_app = create_app(api_core, JobRegistry(api_core), AsyncRunner(api_core))
    api_app.config["TESTING"] = True
    client = api_app.test_client()

    ack_res = client.post(
        "/api/v2/workflows/p-evt/event-ack",
        json={"consumer": "worker-audit", "event_id": last_event_id},
    )
    assert ack_res.status_code == 200

    # CLI verifies consumer inbox is drained
    inbox_after = _run_cli(
        tmp_path, "plan", "event-inbox", "--id", "p-evt", "--consumer", "worker-audit"
    )
    assert inbox_after.returncode == 0, inbox_after.stderr
    assert json.loads(inbox_after.stdout) == []


def test_cross_client_approval_grant_and_revocation_parity(tmp_path):
    core = Core(tmp_path)
    core.create_mission("m-app", "approval parity")
    core.save_workflow_plan(
        "p-app", WorkflowPlan("m-app", (WorkflowTask("t1", "tool.nmap", "192.0.2.10"),))
    )

    # CLI grants approval
    grant = _run_cli(
        tmp_path,
        "plan",
        "approval",
        "grant",
        "--id",
        "p-app",
        "--task",
        "t1",
        "--approval-id",
        "app-cli-rev",
        "--actor",
        "operator",
        "--expires-at",
        str(time.time() + 3600),
    )
    assert grant.returncode == 0, grant.stderr

    # API reads approval list
    api_core = Core(data_dir=tmp_path)
    api_app = create_app(api_core, JobRegistry(api_core), AsyncRunner(api_core))
    api_app.config["TESTING"] = True
    client = api_app.test_client()

    approvals = client.get("/api/v2/workflows/p-app/approvals").get_json()
    assert len(approvals) == 1
    assert approvals[0]["approval_id"] == "app-cli-rev"
    assert approvals[0]["revoked_at"] is None

    # API revokes approval
    revoke = client.post(
        "/api/v2/workflows/p-app/approvals/app-cli-rev/revoke",
        json={"actor": "lead-sec"},
    )
    assert revoke.status_code == 200

    # CLI verifies revocation
    cli_apps = _run_cli(tmp_path, "plan", "approval", "list", "--id", "p-app")
    assert cli_apps.returncode == 0, cli_apps.stderr
    apps_data = json.loads(cli_apps.stdout)
    assert len(apps_data) == 1
    assert apps_data[0]["approval_id"] == "app-cli-rev"
    assert apps_data[0]["revoked_at"] is not None


def test_cross_client_mission_budget_and_limits_parity(tmp_path):
    core = Core(tmp_path)
    core.create_mission("m-budget", "budget parity")

    # CLI sets mission limits
    _run_cli(
        tmp_path, "mission", "cost-limit", "--id", "m-budget", "--max-cost-microusd", "5000000"
    )
    _run_cli(tmp_path, "mission", "rate-limit", "--id", "m-budget", "--min-spacing-s", "2.5")
    _run_cli(tmp_path, "mission", "deadline", "--id", "m-budget", "--unix-time", "1900000000.0")
    _run_cli(
        tmp_path,
        "mission",
        "limits",
        "--id",
        "m-budget",
        "--max-total-attempts",
        "10",
        "--max-concurrency",
        "3",
    )
    _run_cli(tmp_path, "mission", "runtime-limit", "--id", "m-budget", "--max-runtime-s", "120.0")

    # API reads and verifies identical limits
    api_core = Core(data_dir=tmp_path)
    api_app = create_app(api_core, JobRegistry(api_core), AsyncRunner(api_core))
    api_app.config["TESTING"] = True
    client = api_app.test_client()

    budget = client.get("/api/v2/missions/m-budget/budget").get_json()
    assert budget["max_total_attempts"] == 10
    assert budget["max_concurrency"] == 3

    cost = client.get("/api/v2/missions/m-budget/cost").get_json()
    assert cost["cap_microusd"] == 5000000

    rate = client.get("/api/v2/missions/m-budget/rate-limit").get_json()
    assert rate["min_spacing_s"] == 2.5

    runtime = client.get("/api/v2/missions/m-budget/runtime-budget").get_json()
    assert runtime["max_runtime_s"] == 120.0


def test_cross_client_findings_evidence_and_report_parity(tmp_path):
    core = Core(tmp_path)
    core.create_mission("m-rep", "reporting parity")
    core.save_workflow_plan(
        "p-rep", WorkflowPlan("m-rep", (WorkflowTask("t1", "tool.nmap", "192.0.2.10"),))
    )
    core.grant_workflow_approval(
        "p-rep", "t1", "app-rep", "operator", expires_at=time.time() + 3600
    )

    # Simulate an executed attempt with sealed findings
    claim = core.store.claim_ready_workflow_task("p-rep", "worker-1", max_attempts=1)
    attempt_id = claim["attempt_id"]
    core.store.mark_workflow_dispatch_started("p-rep", attempt_id, provider_execution_id=attempt_id)
    core.store.create(attempt_id)
    core.store.set_started(attempt_id, "nmap", "192.0.2.10")
    core.store.add_finding(attempt_id, "open_port", "info", "nmap", {"port": 80, "service": "http"})
    core.store.set_finished(attempt_id, 0, 0.45)
    core.store.seal_engine_v2_provider_result(attempt_id)
    core.store.finish_task_attempt(attempt_id, "succeeded", result={"findings": [{"port": 80}]})

    # CLI evidence and report queries
    cli_ev = _run_cli(tmp_path, "plan", "evidence", "--id", "p-rep")
    assert cli_ev.returncode == 0, cli_ev.stderr
    cli_ev_json = json.loads(cli_ev.stdout)

    cli_rep = _run_cli(tmp_path, "plan", "report", "--id", "p-rep")
    assert cli_rep.returncode == 0, cli_rep.stderr
    cli_rep_json = json.loads(cli_rep.stdout)

    cli_m_rep = _run_cli(tmp_path, "mission", "report", "--id", "m-rep")
    assert cli_m_rep.returncode == 0, cli_m_rep.stderr
    cli_m_rep_json = json.loads(cli_m_rep.stdout)

    # API reads evidence and reports
    api_core = Core(data_dir=tmp_path)
    api_app = create_app(api_core, JobRegistry(api_core), AsyncRunner(api_core))
    api_app.config["TESTING"] = True
    client = api_app.test_client()

    api_ev_res = client.get("/api/v2/workflows/p-rep/evidence")
    assert api_ev_res.status_code == 200
    assert api_ev_res.get_json() == cli_ev_json

    api_rep_res = client.get("/api/v2/workflows/p-rep/report")
    assert api_rep_res.status_code == 200
    assert api_rep_res.get_json() == cli_rep_json

    api_m_rep_res = client.get("/api/v2/missions/m-rep/report")
    assert api_m_rep_res.status_code == 200
    assert api_m_rep_res.get_json() == cli_m_rep_json


def test_cross_client_disconnect_reconnect_and_state_parity(tmp_path, monkeypatch):
    monkeypatch.setenv("WHAXON_V2_EXTERNAL_WORKER", "1")
    core = Core(tmp_path)
    core.create_mission("m-recon-dc", "disconnect reconnect parity")
    core.save_workflow_plan(
        "p-recon-dc",
        WorkflowPlan("m-recon-dc", (WorkflowTask("t1", "tool.nmap", "192.0.2.10"),)),
    )
    core.grant_workflow_approval(
        "p-recon-dc", "t1", "app-dc", "operator", expires_at=time.time() + 3600
    )

    # REST client initiates submission and immediately disconnects
    api_core = Core(data_dir=tmp_path)
    api_app = create_app(api_core, JobRegistry(api_core), AsyncRunner(api_core))
    api_app.config["TESTING"] = True
    client = api_app.test_client()

    sub_res = client.post("/api/v2/workflows/p-recon-dc/run", json={})
    assert sub_res.status_code == 202
    run_id = sub_res.get_json()["run_request_id"]

    # Reconnecting client via CLI checks status
    cli_snap1 = _run_cli(tmp_path, "plan", "run-snapshot", "--id", run_id)
    assert cli_snap1.returncode == 0, cli_snap1.stderr
    assert json.loads(cli_snap1.stdout)["request"]["status"] == "queued"

    # Headless worker claims and starts processing
    worker_core = Core(data_dir=tmp_path)
    claim = worker_core.workflow_requests.claim("worker-dc")
    assert claim is not None
    assert claim["id"] == run_id

    # Reconnecting client via REST API observes active running status
    api_snap1 = client.get(f"/api/v2/workflow-runs/{run_id}/snapshot").get_json()
    assert api_snap1["request"]["status"] == "running"
    assert api_snap1["request"]["owner"] == "worker-dc"

    # Worker finishes execution
    worker_core.workflow_requests.finish(run_id, claim["lease_token"], status="succeeded")

    # Both CLI and REST clients reconnect and confirm terminal succeeded status
    cli_snap2 = _run_cli(tmp_path, "plan", "run-snapshot", "--id", run_id)
    assert cli_snap2.returncode == 0, cli_snap2.stderr
    assert json.loads(cli_snap2.stdout)["request"]["status"] == "succeeded"

    api_snap2 = client.get(f"/api/v2/workflow-runs/{run_id}/snapshot").get_json()
    assert api_snap2["request"]["status"] == "succeeded"


def test_cross_client_error_response_consistency_and_legacy_gui_isolation(tmp_path):
    from whaxon.interfaces.legacy_execution import legacy_gui_execution_enabled

    # 1. Legacy GUI execution isolation
    assert legacy_gui_execution_enabled() is False

    # 2. Consistent error response on unknown workflow plan
    cli_err = _run_cli(tmp_path, "plan", "submit-run", "--id", "unknown-plan")
    assert cli_err.returncode != 0

    api_core = Core(data_dir=tmp_path)
    api_app = create_app(api_core, JobRegistry(api_core), AsyncRunner(api_core))
    api_app.config["TESTING"] = True
    client = api_app.test_client()

    api_err = client.post("/api/v2/workflows/unknown-plan/run", json={})
    assert api_err.status_code == 404
    assert "error" in api_err.get_json()

    # 3. Consistent error response on unknown run request snapshot
    cli_snap_err = _run_cli(tmp_path, "plan", "run-snapshot", "--id", "unknown-req-id")
    assert cli_snap_err.returncode != 0

    api_snap_err = client.get("/api/v2/workflow-runs/unknown-req-id/snapshot")
    assert api_snap_err.status_code == 404
    assert "error" in api_snap_err.get_json()
