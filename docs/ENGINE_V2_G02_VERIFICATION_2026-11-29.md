# Engine V2 G02 consolidated verification — 2026-11-29

## Decision

**HOLD — G02 IS NOT READY FOR SIGN-OFF OR MERGE.** This report records the verification plan and evidence observed while the seven workstreams are being executed. It is not a passing verification report. No changes may be integrated into `main` until every workstream has an exact-head test result, all required checks are green, and the final consolidated verification is signed off.

Repository: `andreipath26/WHAXON-AI-Forensics`  
Audit base: `4340b4f48429a1729ff1f5fb7224bb72efb77032`  
Feature staging branch: `codex/g02-integration-20261129`  
W7 CI candidate branch: `codex/g02-verification-harness-20261129`  
Status: **HOLD**

## Current evidence and limits

The existing G02 test module covers same-origin and cross-origin redirects in the SQLi verifier. The repository also has provider proxy isolation tests. The 2026-11-28 deployment readiness audit keeps G02 **OPEN** and identifies remaining work across original, redirect, DNS-resolved, and secondary request paths; pivots; sessions; worker/cancellation races; external-tool egress restrictions; and deterministic permission enforcement.

The main branch head is newer than the code candidate named in that prior audit. The audit remains historical evidence; this document does not treat its older CI results as verification of current or newly proposed code.

The general workflow `.github/workflows/ci.yml` runs for pull requests targeting `main`. The G02 feature PRs target the staging branch, so they do not by themselves establish that the full suite passed. Workstream 7 adds `.github/workflows/g02-authorization-verification.yml`, triggered for relevant pull requests targeting `main`. It checks out the PR head SHA explicitly, runs focused G02 tests and the full pytest suite with coverage, creates machine-readable counts tied to the candidate SHA, fails if any collected test is skipped or fails, and uploads JUnit, coverage JSON, and test summary artifacts.

W7 PR #307 is being retargeted to `main` as an **unmerged CI candidate only** to execute that workflow. A PR targeting `main` is not a merge or integration. At this report revision, no run of the new workflow has completed, so its output does not yet verify any tests. Tests written via GitHub API without a local checkout remain unverified until exact-head CI records them.

No full `pytest` result, coverage report, or consolidated exact-head test run is recorded in this report. No workstream receives pass credit based on code review alone. A passing workflow is necessary evidence for the tests it actually executed, not proof of untested security claims.

## Seven-workstream verification ledger

A workstream is complete only when its implementation and exact-head tests are available, all applicable CI checks succeed, and its author records the evidence and limitations. “100% pass” means every collected test in the required exact-head run passed with no failures, errors, or skips; it does not mean 100% code coverage.

| # | Workstream | Evidence required before pass | Status at report revision |
|---|---|---|---|
| 1 | Authorization coverage and entry-point uniformity | Entry-point inventory; tests proving supported paths use shared V2 authorization; legacy bypasses removed or explicitly isolated; authorization store outage fails closed. | In progress; no verified exact-head result recorded here. |
| 2 | Target identity, canonicalization, and DNS guardrails | Canonicalization tests; DNS rebinding/address-pinning tests; internal, loopback, link-local, and disallowed address tests; policy for explicitly authorized lab targets documented. | In progress; no verified exact-head result recorded here. |
| 3 | Redirect, secondary request, and storage resilience | Original and redirected request boundary tests; secondary-request authorization recheck; storage outage simulation proving no request is sent. Draft PR #303 exists; no passing exact-head result recorded here. | Pending verification. |
| 4 | Network, environment, and provider isolation | Tests for sanitized subprocess environment, scoped provider channels, and enforced egress restrictions; any limitation must be explicit and must not be presented as isolation. | In progress; no verified exact-head result recorded here. |
| 5 | Scope lifecycle, revocation, and cancellation | Queued/running scope-change tests; approval revocation stops active work; dependent and child work cancellation tests; uncertain external effects remain reconcilable. Draft PR #304 exists; no passing exact-head result recorded here. | Pending verification. |
| 6 | Concurrency, race conditions, and AI bypass | High-contention authorization race tests; adversarial model-output tests showing AI output cannot grant permission. Draft PR #302 exists; no passing exact-head result recorded here. | Pending verification. |
| 7 | Regression, negative testing, and final verification | Full pytest suite; focused G02 suite; coverage artifact; cross-workstream traceability; final report with exact commit and CI run links. W7 workflow and ledger exist; workflow result is pending. | In progress; no consolidated test evidence. |

## Required consolidated run

The updated CI workflow retains the existing three-version pytest matrix and adds the following evidence collection on Python 3.11:

1. Focused G02 tests, including matching `tests/test_engine_v2_g02_*.py` modules and provider proxy isolation tests.
2. Full `pytest` suite with configured parallel execution and coverage for `whaxon.core`.
3. JUnit-derived machine-readable collected/passed/failed/error/skipped counts and pass rates, tied to `github.event.pull_request.head.sha` and the workflow run ID/attempt.
4. Coverage JSON and test summary upload. The workflow fails for a G02 test failure, error, or skip, or a full-suite failure/error. Full-suite skips are counted and reported separately; review them before sign-off.

The final report must record the candidate SHA, exact workflow run and job URLs, collected/passed/failed/skipped counts, coverage artifact and measured result, and a disposition for each failure or skip. Missing, cancelled, skipped, or inconclusive required checks are not passes. Repeat the workflow on the exact consolidated candidate after any fix; a previous SHA's passing result does not carry over.

## Sign-off gate

G02 may leave HOLD only when all of the following are true:

- All seven ledger rows have verified evidence and a recorded reviewer disposition.
- All required tests at the final consolidated candidate have a 100% pass rate, with no unexplained skips or failures.
- The required full-suite and coverage artifacts are retained and tied to the exact candidate SHA.
- No unresolved authorization bypass, SSRF/DNS rebinding path, unvetted egress path, revocation race, cancellation leak, or storage fail-open behavior remains.
- Limitations and external-effect uncertainty are documented.
- Independent security/evidence review is recorded.

Until then, keep feature branches and PRs unmerged. The W7 PR to `main` is only an unmerged CI candidate. **Do not merge to `main`, close G02, or claim deployment readiness.**
