# Verify ownership of updater staging transactions

Step 05 of the [engineering plan](../2026-12-10-efficiency-and-trust-plan.md). Proposed acceptance record for the integration candidate.

## Acceptance

- [ ] Both verified own-bundle update fixtures complete without a new ransomware alert.
- [ ] A mismatched owner, unrelated bundle, destination outside the staging transaction or missing verification still reaches the existing rename decision.
- [ ] Ransomware and atomic-rename regressions, the full Xcode suite, and the synthetic T1486 prevention row pass. Preserve the expected durable evidence for protected cases.

## Evidence and rollback

Attach the redacted replay matrix and signed-build protection results. Revert the shared matcher to the prior scoped updater checks if the evidence shows a coverage change.
