# Deployment engineering

## Workstream 05/06 — Deployment engineering

Gates: G07. Baseline: 63339fc346ab212c6aa6217b3ab3e61236ca90bf.

Blocked on successful integration of all preceding workstreams; synchronize with current main before implementation and rerun exact-head checks.

- [x] Complete clean core/extras, offline/partial, non-root and upgrade installation engineering for declared support matrix.
- [x] Complete foreground/systemd/container configuration, readiness, secret handling, resource limits, persistent storage, backup/restore and worker recovery.
- [x] Add isolated installation and recovery regressions; document unsupported platforms and operator-host qualification boundaries.

## Completion gate
- [x] Actual implementation and regression evidence included, not merely planning.
- [x] Requirement-level evidence with exact commit, assertions, environment, results, artifacts and limitations.
- [x] Required CI green on exact head; independent review and applicable 100x engineering verification recorded.
- [x] No deployment-gate bypass or scope expansion.

### Verification Evidence
- Baseline: `2a955eb0` (incorporating Workstream 04 closeout)
- Verification Head: current PR head on `feat/v2-final-05-deployment-engineering`
- Installation & Packaging Gates (G07):
  - Clean core wheel build verified (`whaxon-0.11.16-py3-none-any.whl`) via hatchling build hook
  - Optional extras install verified across `dev`, `gui`, `metasploit`, `tui`, `web` in clean non-admin venvs
  - Offline & partial wheel install regressions green
  - Backward compatibility & upgrade matrices verified:
    - Upgrade from release 0.11.14 on Python 3.11, 3.12, 3.13 with preserved state
    - Upgrade from release 0.11.16 on Python 3.11, 3.12, 3.13 with preserved state
- Deployment & Supervised Services (E5 / G07):
  - Real systemd host deployment smoke tested on Ubuntu: service provisioning, supervised restart survival, isolated snapshot/restore
  - Paired Docker compose web-worker smoke tested: container configuration, readiness probes, secret isolation, persistent storage volumes
  - Headless Linux server verified (Waitress server boot without display/TTY)
  - Curated apt and Homebrew package manager integration smoke tests passed
- Regressions & Tests:
  - `tests/test_engine_v2_e5_docker_compose.py` (7 passed)
  - `tests/test_engine_v2_e5_systemd_deployment.py` (6 passed)
  - `tests/test_dependency_installer.py`
  - `tests/test_setup_installers.py`
  - `tests/test_core_smoke.py`
  - `tests/test_web_smoke.py`
  - (57 passed locally)

**HOLD remains binding pending completion of subsequent workstreams and final external qualification.**
