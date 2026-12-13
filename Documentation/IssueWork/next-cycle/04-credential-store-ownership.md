# Verify credential-store ownership for apps and helpers

> Current status (13 December 2026): Work in progress; merge and release acceptance remain incomplete. The checklist below is the retained design/evidence record.

After 03 and the accepted 5.2.0 integration baseline. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Recognize a validated app or helper opening the exact credential store it owns. WhatsApp’s own-container cookie case affects authorization. Claude’s preview-cookie case affects alert delivery. Review those outcomes independently. Related issues are #129 and #197.

## Implementation

1. Record the current endpoint decision, durable evidence, delivery level and resulting Activity status for each existing fixture in Default and Strict Mode.
2. Use the verified process identity, enclosing application, user and exact store to establish ownership. Retain the existing narrow mappings for stores whose ownership cannot be established from these facts.
3. Run old and proposed decisions on the same inputs. Review any intentional difference individually before changing the production path.

## Acceptance

- [ ] The WhatsApp fixture allows the verified app’s legitimate own-store operation. The Claude fixture opens its own preview cookies without a new orange alert.
- [ ] Another app’s cookies, another user’s store, an unverified helper and a neighboring container retain the expected protection and evidence in both modes.
- [ ] `CredentialAccessPolicyTests`, the full Xcode suite and the required credential scorecard rows pass. Verify existing incident history survives an upgrade on a test copy.

## Evidence and rollback

Attach a redacted before/after decision table, the exact tested commit and signed build, and installed results from synthetic stores. Reverting this policy should restore the previous scoped ownership checks without rewriting incident data.

## Independent boundary correction

See the [known-owner team boundary](04-known-owner-team-boundary.md) for the
existing generic-fallback mismatch, its focused regression scope and the
separate account/helper/installed gates. Broader generic adoption still follows
the agreed identity-service prerequisites.
