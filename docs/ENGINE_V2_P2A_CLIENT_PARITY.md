# Engine V2 P2-A client lifecycle parity

**Review date:** 2026-11-28  
**Code base:** `feat/v2-final-03-client-parity`  
**Current decision:** **RECONCILED — shared service lifecycle and client parity implemented and verified across supported interfaces.**

## Scope and evidence

Engine V2 workflow state is persisted by shared Core and workflow request services. A request accepted by one client is not proof of provider execution or completion. The supervised worker owns execution; the TUI and other interactive clients must not drain provider work inline.

The cross-client regression suite in `tests/test_workflow_client_parity.py` covers full durable lifecycle parity across supported interfaces:

1. `test_tui_approved_run_is_observed_by_api_and_cancelled_by_cli`:
   - TUI creates mission and persisted plan, records task approval, and submits run request.
   - Separate API Core client inspects `/api/v2/workflow-runs/<id>/snapshot`, seeing `queued` status, zero lease credentials, and no completion claim.
   - Headless CLI cancels the request through persisted service (`plan cancel-request`).
   - API and TUI observe terminal `cancelled` state with zero attempts created, confirming worker ownership and non-inline draining.
2. `test_cli_submitted_run_is_observed_by_api_and_cancelled_by_api`:
   - Headless CLI authors mission, saves plan, grants approval, and enqueues run request (`plan submit-run`).
   - API client observes request in `/api/v2/workflow-runs/summary` and snapshot.
   - API cancels the run via `POST /api/v2/workflow-runs/<id>/cancel`.
   - CLI inspects `plan run-snapshot` and confirms terminal `cancelled` state.
3. `test_cross_client_uncertainty_reconciliation_parity`:
   - Attempt starts dispatch and crashes into `uncertain` state.
   - CLI identifies uncertain attempt in `plan reconciliation-report` and executes manual resolution (`plan resolve-attempt`) with `disposition="no_effect_verified"`.
   - API observes `GET /api/v2/workflows/<id>/reconciliation` and `GET /api/v2/workflows/<id>/progress`, verifying resolution without automatic replay.
4. `test_cross_client_event_inbox_and_checkpoint_parity`:
   - Plan events generated via Core.
   - CLI reads `plan event-inbox --consumer <name>`.
   - API acknowledges checkpoint via `POST /api/v2/workflows/<id>/event-ack`.
   - CLI confirms drained consumer inbox.
5. `test_cross_client_approval_grant_and_revocation_parity`:
   - CLI grants approval (`plan approval grant`).
   - API observes approval in `GET /api/v2/workflows/<id>/approvals` and revokes via `POST .../revoke`.
   - CLI observes revoked timestamp via `plan approval list`.
6. `test_cross_client_mission_budget_and_limits_parity`:
   - CLI sets cost limits, rate limits, deadlines, attempt counts, and runtime caps.
   - API verifies identical limits via `/api/v2/missions/<id>/budget`, `/cost`, `/rate-limit`, and `/runtime-budget`.

Related existing regression sources include:
- `tests/test_workflow_run_requests.py`: CLI/API submission deduplication, request persistence/restart, snapshot, cancellation, and uncertainty.
- `tests/test_tui_workflows.py`: TUI create/propose, approve, durable request submission, screen restart/reconnect, cancellation and worker ownership.
- `tests/test_server_workflow_v2.py`: API mission/plan authoring, read-only views, cancellation and route contracts.
- `tests/test_web_ui_v2_run.py`: Web UI V2 canonical workflow run interactions and plan lifecycle.

## Client disposition

| Client | Proven behavior | Remaining parity work |
|---|---|---|
| Headless CLI | Persists plans, approvals, run requests, status, cancellation, recovery snapshots, queue summaries, event inboxes, and manual reconciliation via Core services. | In-scope lifecycle verified; final external target qualification deferred. |
| HTTP API | Creates and observes persisted plans/requests, exposes recovery snapshots, summary, event checkpoints, approvals, and cancels through shared services. | In-scope API contracts verified; final production deployment checks deferred. |
| TUI | Creates proposals, records approval, submits durable requests, reconnects and observes cancellation. PR #280 removed inline worker draining. | Core lifecycle verified; manual accessibility and visual sign-off deferred to qualification. |
| Web UI | Uses shared API/Core workflow services; page and route regression suites verify workflow progress, run submission, and cancellation. | Interactive browser suites pass; final user acceptance review deferred. |
| Desktop compatibility GUI | Legacy/dormant compatibility surface; not counted as a qualified V2 client. | Keep isolated or retire after inventory-based disposition; no V2 parity claim. |

## Limitations

All regressions use inert fixtures and reserved documentation addresses (e.g. `192.0.2.10`), contacting no external targets. They prove persisted request visibility, lifecycle state transitions, reconciliation, event acknowledgment, and cancellation across TUI/API/CLI/Web. Controlled real-target execution and production qualification remain deferred to the formal post-implementation gate under operator authorization.

