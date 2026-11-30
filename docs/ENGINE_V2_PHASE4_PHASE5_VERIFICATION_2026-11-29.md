# Engine V2 Phase 4 & Phase 5 Verification Record — 2026-11-29

**Scope:** 
- Phase 4: Durable Execution and Recovery (G01 / G05)
- Phase 5: Provider Completion and Qualification (G01 / G02 / G05)
**Disposition:** **RELEASE HOLD — NOT READY TO DEPLOY** (Internal implementation and verification complete; qualification deferred per `AGENTS.md`).

---

## 1. Summary of Completed Implementation & Contracts

### Phase 4: Durable Execution and Recovery (G01 / G05)
- **Lifecycle & State Machine:** Enforced atomic transitions: `queued` -> `running` -> `succeeded` / `failed` / `blocked` / `uncertain` / `cancelled`.
- **Worker Coordination & Fencing:** Fencing tokens (`lease_token`) in `WorkflowRunQueue` protect task leases; heartbeat loss or expiration immediately fences the worker and transitions active work to `uncertain` without blind automated replay.
- **Outbox Delivery Recovery:** `WorkflowEventOutbox` enforces at-least-once lifecycle event delivery with monotonic cursor persistence and cryptographic audit integrity checks before dispatch. Receivers deduplicate on `(plan_id, event.id)`.
- **Budgets & Deadlines:** Enforced hard mission deadlines (`set_mission_deadline`), runtime limits (`set_mission_runtime_limit`), rate limiting (`mission_rate_limits`), and bounded task/attempt limits (`max_tasks`, `max_attempts`, `max_concurrency`). Stop watchers cancel in-flight async providers and fail closed on attempted late commits.

### Phase 5: Provider Completion & Qualification (G01 / G02 / G05)
- **Primary Admitted Catalog Providers:** Portfolio bounded strictly to:
  1. `nmap` (`tool.nmap` / `network.services.discover`)
  2. `nuclei` (`tool.nuclei` / `web.templates.assess`)
  3. `ffuf` (`tool.ffuf` / `web.paths.fuzz`)
  4. `sqlmap` (`tool.sqlmap` / `web.sql_injection.assess`)
  5. `gobuster` (`tool.gobuster` / `web.directories.enumerate`)
- **Strict Execution Isolation:**
  - `_provider_process_environment()` strips ambient proxy configuration (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `FTP_PROXY`, `NO_PROXY`), authentication tokens, and custom Python import paths.
  - Subprocess execution receives an isolated, temporary `HOME` directory.
- **Deterministic Result Normalization & Sealing:**
  - Adapters parse raw output into structured `Finding` objects with standard severity levels, CWE mappings, CVSS scores, and conservative remediation guidance.
  - Non-vulnerability findings (e.g., HTTP 200/301/403 path discovery in ffuf and Gobuster) are classified as `info` with explicit reachability notices.
  - Zero exit code seals results in `JobStore` (`seal_engine_v2_provider_result`); non-zero exits or timeouts fail closed without sealing.
- **Recovery Classification:**
  - Observational providers (`nmap`, `gobuster`, `ffuf`, `nuclei`) permit result-only recovery (`provider_supports_result_only_recovery == True`).
  - Active injection providers (`sqlmap`) are strictly excluded from automated recovery (`provider_supports_result_only_recovery == False`), requiring explicit operator reconciliation.

---

## 2. Test Verification Coverage

- `tests/test_engine_v2_phase4_durable_execution.py`: Lifecycle state transitions, lease fencing tokens, outbox delivery & cursor recovery, deadline/runtime cancellation.
- `tests/test_engine_v2_core_providers_qualification.py`: Catalog target classification, environment isolation, adapter normalization, error handling/sealing, and recovery classification for the 5 core tools.
- `tests/test_engine_v2_e3_provider_job_recovery.py`: Result recovery vs. manual reconciliation boundaries.
- `tests/test_engine_v2_e3_lease_loss_watch.py`: Lost lease cancellation.
- `tests/test_engine_v2_e3_outbox_delivery.py`: Monotonic event outbox delivery.

---

## 3. Deployment Hold Status

Engine V2 remains on strict **RELEASE HOLD**.
External target testing, independent security review, manual accessibility review, and production recovery validation are deferred until the complete V2 engine and V2 UI implementation scope is finalized.
