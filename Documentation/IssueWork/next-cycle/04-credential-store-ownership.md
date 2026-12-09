# Verify credential-store ownership for apps and helpers

Step 04 of the [engineering plan](../2026-12-10-efficiency-and-trust-plan.md). Proposed acceptance record for the integration candidate.

## Acceptance

- [ ] The WhatsApp fixture allows the verified app’s legitimate own-store operation. The Claude fixture opens its own preview cookies without a new orange alert.
- [ ] Another app’s cookies, another user’s store, an unverified helper and a neighboring container retain the expected protection and evidence in both modes.
- [ ] `CredentialAccessPolicyTests`, the full Xcode suite and the required credential scorecard rows pass. Verify existing incident history survives an upgrade on a test copy.

## Evidence and rollback

Attach a redacted before/after decision table, the exact tested commit and signed build, and installed results from synthetic stores. Reverting this policy should restore the previous scoped ownership checks without rewriting incident data.
