# Engine V2 G02 consolidated verification — 2026-11-29

## Decision

**HOLD — G02 IS NOT READY FOR SIGN-OFF OR MERGE.** Feature workstreams remain isolated, open PRs. W4 is in progress on its CI failures but remains blocked on trusted V2 approval-capability propagation and enforced egress controls for standalone CLI, TUI, and GUI execution. No combined candidate run exists while W4 is unresolved.

Repository: `andreipath26/WHAXON-AI-Forensics`  
Audit base: `4340b4f48429a1729ff1f5fb7224bb72efb77032`  
Staging branch: `codex/g02-integration-20261129`  
Status: **HOLD**  
All PRs below are open and unmerged; no feature branches have been integrated.

## Exact-head workstream ledger

For each full-suite run, skipped tests are shown separately. A full-suite lane passes with zero failed tests and errors; environment-scoped skips are not counted as passes. Focused G02 tests must have zero failures, errors, and skips. Each feature PR CI run below tests its own isolated head against the repository base, not a combined feature candidate.

| # | Workstream / PR | Exact head SHA | Exact CI run | Pytest evidence | Status |
|---|---|---|---|---|---|
| 1 | Authorization and entry-point uniformity — [PR #308](https://github.com/andreipath26/WHAXON-AI-Forensics/pull/308) | `40c1f9edbcb6706bcfa80d1976c3143b30283b8b` | [#46246867707](https://github.com/andreipath26/WHAXON-AI-Forensics/actions/runs/46246867707) — success | Python 3.11: 2,546 passed, 0 failed, 20 skipped. Python 3.12/3.13: each 2,543 passed, 0 failed, 23 skipped. | CI pass; subagent sign-off complete. |
| 2 | Target identity and DNS guardrails — [PR #306](https://github.com/andreipath26/WHAXON-AI-Forensics/pull/306) | `fdcdfa9476bb76904037fd9d8538bb4589f0e336` | [#46247244039](https://github.com/andreipath26/WHAXON-AI-Forensics/actions/runs/46247244039) — success | Python 3.11: 2,573 passed, 0 failed, 20 skipped. Python 3.12/3.13: each 2,570 passed, 0 failed, 23 skipped. An earlier run was cancelled; this is the successful exact-head run. | CI pass; subagent sign-off complete. |
| 3 | Redirect, secondary-request, and storage resilience — [PR #303](https://github.com/andreipath26/WHAXON-AI-Forensics/pull/303) | `57b4acfb4092429c2361bfe86a12021f034cc7dd` | [#46245491212](https://github.com/andreipath26/WHAXON-AI-Forensics/actions/runs/46245491212) — success | Python 3.11: 2,541 passed, 0 failed, 20 skipped. Python 3.12/3.13: each 2,538 passed, 0 failed, 23 skipped. | CI pass; independent consolidated review remains pending. |
| 4 | Network, environment, and provider isolation — [PR #305](https://github.com/andreipath26/WHAXON-AI-Forensics/pull/305) | `95ec98c966fada89ec683bc82ae0edc5caf7f5ec` | [#46248904481](https://github.com/andreipath26/WHAXON-AI-Forensics/actions/runs/46248904481) — failure | Python 3.11: 2,570 passed, 3 failed, 23 skipped. Python 3.12: 2,573 passed, 3 failed, 20 skipped. Python 3.13: 2,570 passed, 3 failed, 23 skipped. Same three failures in every lane. | **Fix in progress; no sign-off.** CI failures and architecture blockers remain (details below). |
| 5 | Scope lifecycle, revocation, and cancellation — [PR #304](https://github.com/andreipath26/WHAXON-AI-Forensics/pull/304) | `9634ca774a329957b1ef5d3233adbe8d2314c77a` | [#46247572675](https://github.com/andreipath26/WHAXON-AI-Forensics/actions/runs/46247572675) — success | Python 3.11: 2,542 passed, 0 failed, 20 skipped. Python 3.12/3.13: each 2,539 passed, 0 failed, 23 skipped. | CI pass; subagent sign-off complete. |
| 6 | Concurrency, race conditions, and AI bypass — [PR #302](https://github.com/andreipath26/WHAXON-AI-Forensics/pull/302) | `7a54c74bd3a9331ce1c82ada8ba22883a80d8615` | [#46248568143](https://github.com/andreipath26/WHAXON-AI-Forensics/actions/runs/46248568143) — success | Python 3.11: 2,542 passed, 0 failed, 20 skipped. Python 3.12/3.13: each 2,539 passed, 0 failed, 23 skipped. Both W6 race tests ran without skips. | CI pass; subagent sign-off complete. |
| 7 | Regression harness and consolidated verification — [PR #307](https://github.com/andreipath26/WHAXON-AI-Forensics/pull/307) | `4c0fbb5aea8f26603272f859df3d09b97119e2ad` | [#46247520945](https://github.com/andreipath26/WHAXON-AI-Forensics/actions/runs/46247520945) — success | Focused G02: 12 passed, 0 failed, 0 errors, 0 skipped (100%). Full pytest: 2,538 passed, 0 failed, 0 errors, 20 skipped of 2,558 (99.22% of collected; all non-skipped passed). `whaxon.core` coverage: 80.22548070272514% across 63 files. | Harness pass on W7-only candidate; **not** a consolidated feature run. |

### W4 blockers and failed tests

W4 PR #305 adds subprocess environment sanitation, provider endpoint checks, central HTTP proxy/redirect protections, and systemd IP filtering. Its exact-head CI run failed on the same tests in Python 3.11, 3.12, and 3.13:

- `test_systemd_analyze_verifies_production_units_and_egress_dropins_when_available`: `whaxon.service` could not start because `sysinit.target` was absent.
- `test_systemd_egress_filter_allows_loopback_and_denies_nonloopback_when_supported`: the non-loopback egress probe timed out.
- `test_systemd_worker_shares_web_identity_and_persistent_state`: `KeyError: RequiresMountsFor`.

These test failures are separate from the architecture blockers that keep W4 open:

- Existing V2 approval persistence/revalidation has no trusted signed capability issuer carrying immutable task, approval, provider, and scope identity to the provider boundary.
- No authorization-aware egress broker currently enforces such a capability.
- Systemd deny-by-default rules apply only to processes started inside the two service units. Standalone CLI, TUI, and GUI processes remain outside those cgroups and can make direct egress.
- The external provider cannot validate WHAXON's approval record, and the provider channel is not cryptographically bound to immutable provider/scope/approval identity.

Fixing the three CI failures alone will not close W4. Required capability propagation and egress enforcement across standalone entry points must also be implemented and verified.

## W7 verification artifact

W7 CI artifact [#15304294560](https://github.com/andreipath26/WHAXON-AI-Forensics/actions/runs/46247520945/artifacts/15304294560) contains focused/full JUnit, coverage JSON, and machine-readable counts. Artifact digest: `sha256:b7d627a25a5940c23859cefd830ba1c7f1e22bb607464ecb7af34b691ea68a5a`. It ties source head `4c0fbb5aea8f26603272f859df3d09b97119e2ad` to tested merge candidate `fe3f58272601ad947647ca32344861273325d918`, workflow run `46247520945`, attempt 1.

This artifact verifies W7's harness on its isolated candidate based on main. It does not include PRs #302–#306 and does not constitute a combined G02 candidate run.

## Consolidated verification still required

After W4's CI failures are fixed and its trusted approval-capability path and standalone egress controls are implemented:

1. Stage all six feature workstreams on one non-main G02 candidate without merging to `main`.
2. Run focused G02 tests and full pytest with coverage on that exact combined SHA.
3. Retain JUnit, coverage JSON, and machine-readable counts tied to the combined SHA and Actions run.
4. Resolve every failure and document each skip; repeat at the final candidate SHA.
5. Obtain independent security/evidence review and record sign-off.

No combined-candidate pytest count or coverage result exists.

## Sign-off gate

G02 remains **HOLD** until all seven workstreams have verified exact-head results, W4 blockers are resolved, and a final combined candidate has a passing consolidated test run and independent review. No PR may be merged to `main`, and no deployment-readiness claim may be made before that gate is satisfied.
