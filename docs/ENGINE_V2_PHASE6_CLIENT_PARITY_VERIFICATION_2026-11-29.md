# Engine V2 Phase 6 Client Parity Verification Record — 2026-11-29

**Scope:** Phase 6: Complete Client Parity (G01 / G05)  
**Disposition:** **RELEASE HOLD — NOT READY TO DEPLOY** (Internal implementation and verification complete; qualification deferred per `AGENTS.md`).

---

## 1. Summary of Completed Implementation & Client Parity

### Cross-Client Architecture & Shared Services
- All client modes (**CLI**, **TUI**, **REST API**, **Web UI**, and **Headless Worker**) interact strictly through shared V2 services in `Core`, `JobStore`, and `WorkflowRunQueue`.
- No client interface drains provider work inline; all executions are queued as durable run intents and claimed by supervised workers.
- The dormant legacy Qt GUI (`whaxon.interfaces.gui`) has been fully isolated and retired; `legacy_gui_execution_enabled()` returns `False` unconditionally.

### Core Operations Coverage
1. **Mission Management:**
   - Creation and inspection parity across CLI (`whaxon workflow mission create`, `whaxon workflow mission list`) and REST API (`POST /api/v2/missions`, `GET /api/v2/missions`).
2. **Plan & Task Inspection:**
   - Typed plan persistence, task dependency resolution, and plan digest checking across CLI (`whaxon workflow plan save`, `whaxon workflow plan show`), REST API (`POST /api/v2/workflows`, `GET /api/v2/workflows/<id>`), and TUI (`WorkflowScreen`).
3. **Approval Lifecycle:**
   - Explicit task-level approval granting and revocation across CLI (`whaxon workflow plan approval grant`, `whaxon workflow plan approval revoke`), REST API (`POST /api/v2/workflows/<id>/approvals/<app_id>/revoke`), and TUI (`_approve_task`).
4. **Execution Request Submission & Reconnect:**
   - Idempotent request submission (`POST /api/v2/workflows/<id>/run` and `whaxon workflow plan submit-run`) yielding a durable `run_request_id`.
   - Client disconnection during queued or active running states preserves the intent; reconnecting via CLI (`run-snapshot`), REST API (`/snapshot`), or TUI (`_refresh_request_status`) observes identical, non-replayable state.
5. **Budgets & Limits Configuration:**
   - Cost caps (`cost-limit`), rate spacing (`rate-limit`), deadlines (`deadline`), and runtime limits (`runtime-limit`) configured via CLI or API are immediately reflected across all interfaces.
6. **Cancellation & Recovery:**
   - In-flight or queued requests cancelled via CLI or API immediately propagate to all client snapshots and cancel active worker coroutines.
   - Uncertain execution attempts are listed in reconciliation reports (`reconciliation-report`) and support operator manual disposition (`resolve-attempt` with `no_effect_verified`) without automatic replay.
7. **Findings, Evidence & Reports:**
   - Evidence inspection (`whaxon workflow plan evidence` and `GET /api/v2/workflows/<id>/evidence`) produces identical sealed finding records.
   - Plan-level and mission-level reports (`whaxon workflow plan report`, `whaxon workflow mission report`, `GET /api/v2/workflows/<id>/report`, `GET /api/v2/missions/<id>/report`) generate consistent, deterministic report structures.

---

## 2. Regression Scenarios Matrix

| Scenario | Tested Interfaces | Focus Area | Status |
|---|---|---|---|
| **Scenario 1** | TUI $\rightarrow$ REST API $\rightarrow$ CLI $\rightarrow$ TUI | Approved run submission via TUI, API snapshot observation, CLI cancellation, TUI refresh to cancelled state with zero worker side-effects. | **PASS** |
| **Scenario 2** | CLI $\rightarrow$ REST API $\rightarrow$ CLI | Headless CLI run submission, API queue summary/snapshot observation, API cancellation, CLI snapshot confirmation. | **PASS** |
| **Scenario 3** | CLI $\leftrightarrow$ REST API | Worker crash to uncertain state, CLI reconciliation report, operator manual disposition (`no_effect_verified`), API reconciliation observation. | **PASS** |
| **Scenario 4** | CLI $\leftrightarrow$ REST API | Event emission, CLI event inbox read, API checkpoint acknowledgment, CLI verification of inbox drain. | **PASS** |
| **Scenario 5** | CLI $\leftrightarrow$ REST API | CLI approval grant, API approval list observation, API revocation, CLI confirmation of revoked state. | **PASS** |
| **Scenario 6** | CLI $\leftrightarrow$ REST API | CLI mission limit & budget configuration, API budget/cost/rate-limit/runtime-budget verification. | **PASS** |
| **Scenario 7** | CLI $\leftrightarrow$ REST API | Findings, evidence, and report parity: CLI evidence/report/mission-report matches REST API endpoints without side effects. | **PASS** |
| **Scenario 8** | REST API $\rightarrow$ CLI $\rightarrow$ Headless Worker | Client disconnect during request queue/execution preserves durable request state across CLI, REST API, and headless worker. | **PASS** |
| **Scenario 9** | CLI $\leftrightarrow$ REST API | Consistent 404/non-zero error responses on invalid plans/requests and strict retirement of legacy GUI execution. | **PASS** |

---

## 3. Deployment Hold Status

Engine V2 remains on strict **RELEASE HOLD**.
Per `AGENTS.md`, qualification tasks (controlled real-target testing, independent security review, manual accessibility review, and production upgrade/rollback exercises) remain deferred until the complete V2 implementation scope is finalized.
