# Verify ownership of updater staging transactions

> Current status (13 December 2026): Parked reference tests; no active implementation PR until this work is next. The checklist below is the retained design/evidence record.

After the credential ownership work in 04. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Prevent ransomware false alerts when a verified updater finishes staging resources inside its own target app. Use the existing WhatsApp and OpenAI/Sparkle cases as the reference. Related issue #130.

## Implementation

1. Capture the actor and responsible-app identities, source and destination, staging transaction and expected outcome for both updater fixtures, including a helper acting for the updater.
2. Extract the shared ownership check from the narrow rules. Require verifiable owner and updater identities and a source and destination bound to the same target bundle and staging transaction.
3. Keep uncertain cases in the existing rename policy. Compare old and proposed decisions on the same rename sequence before adopting the shared check.

## Acceptance

- [ ] Both verified own-bundle update fixtures complete without a new ransomware alert.
- [ ] A mismatched owner, unrelated bundle, destination outside the staging transaction or missing verification still reaches the existing rename decision.
- [ ] Ransomware and atomic-rename regressions, the full Xcode suite, and the synthetic T1486 prevention row pass. Preserve the expected durable evidence for protected cases.

## Evidence and rollback

Attach the redacted replay matrix and signed-build protection results. Revert the shared matcher to the prior scoped updater checks if the evidence shows a coverage change.

## Independent preparation

The [38-row updater reference contract](05-updater-reference-contract.md) captures
current pure-policy decisions and the existing external validation gate. This
is a comparison foundation, not a generic ownership rollout, installed update
result or protection scorecard pass.
