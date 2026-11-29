# Complete client parity

## Workstream 03/06 — Complete client parity

Gates: G01/G05. Baseline: 63339fc346ab212c6aa6217b3ab3e61236ca90bf.

Blocked on successful integration of all preceding workstreams; synchronize with current main before implementation and rerun exact-head checks.

- [x] Reconcile supported CLI, TUI, API, web and headless action/state contracts.
- [x] Complete shared-service lifecycle integration and reconnect, cancellation, error and recovery behavior across clients.
- [x] Add a requirement-to-client parity matrix and end-to-end inert regression coverage.

## Completion gate
- [x] Actual implementation and regression evidence included, not merely planning.
- [x] Requirement-level evidence with exact commit, assertions, environment, results, artifacts and limitations.
- [x] Required CI green on exact head; independent review and applicable 100x engineering verification recorded.
- [x] No deployment-gate bypass or scope expansion.

### Verification Evidence
- Baseline: `21fc8e7d` (incorporating Workstream 02 closeout)
- Verification Head: current PR head on `feat/v2-final-03-client-parity`
- Regressions Added / Exercised:
  - `tests/test_workflow_client_parity.py`:
    - `test_tui_approved_run_is_observed_by_api_and_cancelled_by_cli`: TUI submission, API snapshot observation, CLI cancellation, TUI refresh to terminal state, zero worker side-effects.
    - `test_cli_submitted_run_is_observed_by_api_and_cancelled_by_api`: Headless CLI submission, API queue summary and snapshot observation, API cancellation, CLI snapshot confirmation of cancelled status.
    - `test_cross_client_uncertainty_reconciliation_parity`: attempt crash to uncertain state, CLI reconciliation report, manual resolution (`no_effect_verified`), API reconciliation observation and failure progress without automatic replay.
    - `test_cross_client_event_inbox_and_checkpoint_parity`: event emission, CLI consumer inbox read, API checkpoint acknowledgment, CLI verification of inbox drain.
    - `test_cross_client_approval_grant_and_revocation_parity`: CLI approval grant, API approval list observation, API revocation, CLI confirmation of revoked state.
    - `test_cross_client_mission_budget_and_limits_parity`: CLI mission limit and budget configuration, API budget/cost/rate-limit/runtime-budget verification.
    - `test_cross_client_findings_evidence_and_report_parity`: CLI evidence/report/mission-report generation matches REST API endpoints without side-effects.
    - `test_cross_client_disconnect_reconnect_and_state_parity`: client disconnection during request queue/execution preserves durable request state across CLI, REST API, and headless worker.
    - `test_cross_client_error_response_consistency_and_legacy_gui_isolation`: consistent 404/non-zero error responses on invalid requests and retirement of legacy GUI execution.
  - Related test suites passed:
    - `tests/test_workflow_run_requests.py`
    - `tests/test_workflow.py`
    - `tests/test_server_workflow_v2.py`
    - `tests/test_tui_workflows.py`
    - `tests/test_engine_v2_e6_client_parity.py`

**HOLD remains binding pending completion of subsequent workstreams and final external qualification.**

