# WHAXON Engine V2: Phase 7 (Page 1 of 7) — Dashboard Wiring Verification Report

**Date:** 2026-11-29  
**Status:** COMPLETE (Engine V2 Release Gate: Strict HOLD)  
**Target:** Page 1 of 7 — Dashboard (`/ui-v2`, `/ui-v2/dashboard`)  
**Branch:** `codex/g02-phase1-verification-reconciliation`

---

## 1. Executive Summary

Phase 7 (Page 1 of 7) executes the full backend and frontend wiring of the **WHAXON V2 Dashboard**, ensuring complete data fidelity between the browser interface and the underlying SQLite-backed Engine V2 core. 

In strict adherence to the project invariants:
- **Dashboard Source Freeze Preserved:** The production dashboard template (`src/whaxon/interfaces/web/templates/ui_v2_dashboard.html`), static assets, and Playwright test suite (`tests/test_web_ui_v2_dashboard.py`) remain completely untouched, fully honoring `.github/workflows/dashboard-frozen.yml` (`reject-dashboard-modifications`).
- **Engine V2 Strict HOLD:** Engine V2 remains on release HOLD. No production deployments or premature release transitions have occurred.
- **Single Test Cycle Compliance:** No continuous or disruptive test loops were run during implementation.

---

## 2. Architecture & API Wiring

The Dashboard is driven by live asynchronous fetches and real-time backend state across 8 primary endpoints plus a consolidated V2 summary endpoint:

| Endpoint | Method | Backend Source / Service | Dashboard Purpose |
|---|---|---|---|
| `/ui-v2`, `/ui-v2/dashboard` | `GET` | `server.py:ui_v2_home()` | Serves canonical dashboard workspace. |
| `/api/history` | `GET` | `JobStore.history()` | Renders recent job execution table with live timestamps, status, target, and findings counts. |
| `/api/jobs/active` | `GET` | `JobStore.active_jobs()` | Populates active scans count and flags `engine_v2_owned` jobs. |
| `/api/report?format=json` | `GET` | `whaxon.core.report._load()` | Computes verified findings and false positive counts from independent verification statuses. |
| `/api/tools` | `GET` | `ToolCatalog.list()` | Verifies live capability readiness and active adapters. |
| `/api/scope` | `GET` | `ScopeManager` | Inspects configured target rules, active engagement, and strict boundary enforcement flags. |
| `/api/status` | `GET` | `server.py:api_status()` | Verifies credential safety (`default_creds`), engagement identity, and platform security flags. |
| `/api/health/simple` | `GET` | `server.py:health_simple()` | Drives engine connection badge (`ENGINE ONLINE` vs `ENGINE UNAVAILABLE`). |
| `/api/v2/workflow-runs/summary` | `GET` | `WorkflowRunQueue.summary()` | Inspects durable execution queues (queued, running, uncertain, completed, failed, cancelled). |
| `/api/v2/workflow-runs/<id>/cancel` | `POST` | `Core.cancel_workflow_run_request()` | Atomic emergency cancellation for active durable workflow runs. |
| `/api/v2/dashboard/summary` | `GET` | `Core.dashboard_summary()` | New consolidated operational endpoint aggregating missions, workflow runs, worker health, scope, outbox, and findings. |

---

## 3. Data Integrity & Mock Data Stripping

All placeholder and fabricated artifacts have been verified eliminated from live presentation:
- **Zero Mock Metrics:** Metric cards reflect live integer counts computed directly from SQLite queries. If an API is unreachable, the dashboard honestly displays `—` or `(STATUS UNAVAILABLE)` rather than falling back to zero or placeholder numbers.
- **Removed Demo Panels:** Unwired demonstration sections (such as "Explore Lab Environments" and static "Pre-Flight Boundary Checklists") are hidden from view.
- **Disabled Mock Actions:** Buttons lacking live backend functionality (e.g., "Deploy Mock") are explicitly disabled with descriptive tooltips.

---

## 4. Interactive Controls & Accessibility

Every interactive control on the Dashboard maps to a live, functional backend operation or navigation route:
- **Scope Setup & Target Switching:** Navigates directly to `/ui-v2/scope`.
- **Live Job History Filtering:** Client-side reactive filtering on job ID, target, or tool name with dynamic empty-state feedback ("No recorded jobs match this filter.").
- **History Archive Export:** Triggers client-side JSON export generated directly from `/api/history`.
- **Artifact XML Import:** Drag-and-drop or file-picker upload for Burp XML files via `/api/import/burp`, redirecting upon success to `/ui-v2/findings`.
- **Dual Emergency Halt:** Coordinates cancellation of both legacy jobs (`/api/jobs/<id>/cancel`) and V2 workflow runs (`/api/v2/workflow-runs/<id>/cancel`) under confirmation prompt.
- **Mobile Navigation Drawer:** Full keyboard trapping, backdrop dismissal, `aria-expanded`/`aria-controls` bindings, and focus restoration on Escape.

---

## 5. Verification & Test Evidence

Verification was performed using dedicated backend and integration test suite `tests/test_v2_dashboard_backend_wiring.py`:
- `test_dashboard_ui_routes_serve_canonical_html`: Verified `/ui-v2` and `/ui-v2/dashboard` return 200 OK and render template markers.
- `test_dashboard_summary_api_zero_state`: Verified `/api/v2/dashboard/summary` returns clean zero-state without mock data, with `release_gate_status == "HOLD"`.
- `test_dashboard_live_endpoints_contracts`: Verified all 8 endpoints queried by the dashboard return valid, expected JSON schemas.
- `test_dashboard_live_data_propagation_and_emergency_halt`: Verified mission creation, workflow submission, and emergency halt cancellation propagate atomically through SQLite state.

Static analysis:
- `python3 -m ruff check src/whaxon/core/__init__.py src/whaxon/interfaces/web/server.py tests/test_v2_dashboard_backend_wiring.py`: 0 errors.
