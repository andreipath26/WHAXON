"""Integration and backend wiring verification for V2 Dashboard.

Verifies live API contracts, zero-state representations, real SQLite state
connectivity, and emergency halt integration without touching frozen dashboard UI files.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from whaxon.core import Core
from whaxon.interfaces.web.server import AsyncRunner, JobRegistry, create_app


def _make_test_client():
    temp_dir = tempfile.TemporaryDirectory()
    core = Core(Path(temp_dir.name))
    registry = JobRegistry(core)
    runner = AsyncRunner(core)
    app = create_app(core, registry, runner)
    app.config["TESTING"] = True
    client = app.test_client()
    return temp_dir, core, client


def test_dashboard_ui_routes_serve_canonical_html():
    """Verify both /ui-v2 and /ui-v2/dashboard serve the dashboard template."""
    temp_dir, _core, client = _make_test_client()
    try:
        resp1 = client.get("/ui-v2")
        assert resp1.status_code == 200
        assert b"dashboard-engine-state" in resp1.data
        assert b"/api/history" in resp1.data

        resp2 = client.get("/ui-v2/dashboard")
        assert resp2.status_code == 200
        assert resp2.data == resp1.data
    finally:
        temp_dir.cleanup()


def test_dashboard_summary_api_zero_state():
    """Verify /api/v2/dashboard/summary provides clean zero-state without mock data."""
    temp_dir, _core, client = _make_test_client()
    try:
        resp = client.get("/api/v2/dashboard/summary")
        assert resp.status_code == 200
        data = resp.get_json()

        assert data["schema_version"] == "whaxon.engine-v2.dashboard-summary.v1"
        assert data["release_gate_status"] == "HOLD"
        assert isinstance(data["snapshot_at"], float)

        # Missions zero-state
        assert data["missions"]["total"] == 0
        assert data["missions"]["recent"] == []

        # Workflow run queue zero-state
        runs = data["workflow_runs"]
        assert runs["counts"]["queued"] == 0
        assert runs["counts"]["running"] == 0
        assert runs["active_requests"] == []

        # Worker health
        assert data["worker"]["ready"] is False

        # Authorization & scope
        auth = data["authorization"]
        assert auth["current_epoch"] == 1
        assert auth["scope"]["enabled"] is True
        assert auth["scope"]["engagement"] == "default"
        assert isinstance(auth["scope"]["in_scope_count"], int)

        # Outbox zero-state
        assert data["outbox"]["total_events"] == 0

        # Findings zero-state
        findings = data["findings"]
        assert findings["total"] == 0
        assert findings["verified"] == 0
        assert findings["false_positives"] == 0
        assert findings["severity_counts"]["critical"] == 0

        # Active jobs
        assert data["active_jobs"] == []
    finally:
        temp_dir.cleanup()


def test_dashboard_live_endpoints_contracts():
    """Verify all 8 live endpoints consumed by the Dashboard return valid structures."""
    temp_dir, _core, client = _make_test_client()
    try:
        # 1. /api/history
        resp = client.get("/api/history")
        assert resp.status_code == 200
        assert isinstance(resp.get_json(), list)

        # 2. /api/jobs/active
        resp = client.get("/api/jobs/active")
        assert resp.status_code == 200
        assert isinstance(resp.get_json(), list)

        # 3. /api/report?format=json
        resp = client.get("/api/report?format=json")
        assert resp.status_code == 200
        report = resp.get_json()
        assert "jobs" in report
        assert isinstance(report["jobs"], list)

        # 4. /api/tools
        resp = client.get("/api/tools")
        assert resp.status_code == 200
        tools = resp.get_json()
        assert isinstance(tools, list)

        # 5. /api/scope
        resp = client.get("/api/scope")
        assert resp.status_code == 200
        scope = resp.get_json()
        assert "enabled" in scope
        assert "in_scope" in scope

        # 6. /api/status
        resp = client.get("/api/status")
        assert resp.status_code == 200
        status = resp.get_json()
        assert "scope_enabled" in status
        assert "engagement" in status

        # 7. /api/health/simple
        resp = client.get("/api/health/simple")
        assert resp.status_code in (200, 503)
        health = resp.get_json()
        assert "ok" in health
        assert isinstance(health["ok"], bool)

        # 8. /api/v2/workflow-runs/summary
        resp = client.get("/api/v2/workflow-runs/summary")
        assert resp.status_code == 200
        queue = resp.get_json()
        assert "counts" in queue
        assert "active_requests" in queue
    finally:
        temp_dir.cleanup()


def test_dashboard_live_data_propagation_and_emergency_halt():
    """Verify live state updates propagate to the Dashboard APIs and emergency halt cancels runs."""
    from whaxon.core.workflow import WorkflowPlan, WorkflowTask

    temp_dir, core, client = _make_test_client()
    try:
        # Create a mission
        core.create_mission("m-dashboard", "Comprehensive security posture validation")

        # Create a workflow plan & submit a run request
        plan = WorkflowPlan(
            "m-dashboard",
            (WorkflowTask("task-01", "fixture", "192.168.1.100"),),
        )
        core.save_workflow_plan("plan-dashboard-01", plan)
        run_req = core.enqueue_workflow_run("plan-dashboard-01")
        assert run_req["status"] == "queued"

        # Check /api/v2/dashboard/summary reflects the new mission and active run
        resp = client.get("/api/v2/dashboard/summary")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["missions"]["total"] == 1
        assert data["missions"]["recent"][0]["id"] == "m-dashboard"
        assert data["workflow_runs"]["counts"]["queued"] == 1
        assert len(data["workflow_runs"]["active_requests"]) == 1
        assert data["workflow_runs"]["active_requests"][0]["id"] == run_req["id"]

        # Emergency halt: cancel active workflow run via POST /api/v2/workflow-runs/<id>/cancel
        cancel_resp = client.post(f"/api/v2/workflow-runs/{run_req['id']}/cancel")
        assert cancel_resp.status_code == 200
        cancel_data = cancel_resp.get_json()
        assert cancel_data["cancellation_requested"] is True

        # Check /api/v2/dashboard/summary reflects the cancellation
        resp2 = client.get("/api/v2/dashboard/summary")
        data2 = resp2.get_json()
        assert data2["workflow_runs"]["counts"]["queued"] == 0
        assert data2["workflow_runs"]["counts"]["cancelled"] == 1
        assert len(data2["workflow_runs"]["active_requests"]) == 0
    finally:
        temp_dir.cleanup()

