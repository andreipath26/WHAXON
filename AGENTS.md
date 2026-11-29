# WHAXON repository instructions

Before changing V2 UI routes, templates, designs, browser tests, or UI-facing API contracts, read and apply [the UI crosswalk](docs/V2_UI_MANDATORY_CROSSWALK.md). Preserve supplied design inputs and the product's supported desktop scope.

## Delivery order

Complete the agreed V2 engine, V2 UI, and remaining v1.0 implementation scope before starting final external validation. Run unit, integration, static, and browser tests continuously during implementation; these are internal development checks and must not be postponed.

After the agreed implementation scope is complete and internal checks pass, run the deferred qualification work: controlled real-target testing with explicit authorization, independent review, manual accessibility review, and production-like install, upgrade, rollback, and recovery exercises. Deploy to production only after the release candidate passes that qualification.

Do not represent historical repository text as an operator decision without a verifiable approval record. Track evidence, limitations, and current status in the canonical roadmap and subject masters.

## CI tiers (development, merge, release)

- Keep incremental work in draft PRs. Documentation/UI-only drafts use the primary Python suite and focused security regressions; protected README/dashboard checks still run. Core, authorization, deployment, packaging, workflow, unknown or incomplete change sets run the entire matrix even in drafts. A skipped job is not acceptance evidence.
- Mark the final candidate ready for review to trigger the complete existing CI matrix. Require the **Full merge verification** check and protected-file workflows, all on the current candidate; do not merge a draft or a failed/cancelled/partial run. Pushes to main always run the complete matrix. Manual CI dispatch is full but does not qualify publication.
- Preserve the release workflow and exact-main-push-SHA CI preflight. Final external qualification and operator approval remain separate requirements; green CI never lifts HOLD.
- Repository administrator must configure main ruleset/required checks and require current base before merge. Until configured, enforce the same checks explicitly before merging. Do not use branch protection bypasses.
- Reuse compatible artifacts/caches only after measured correctness and retention checks; do not remove a test to shorten CI. Keep commits consolidated and avoid triggering repeated runs for trivial edits.
