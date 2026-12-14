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

## Helper observation cost and remaining coverage

Helper-cookie observation runs only after the existing credential admission gate,
not on coalesced opens or in the AUTH decision. Containing-app enrichment now uses
an additional bounded single-flight positive/negative cache before Security work,
keyed by the helper's ES cdhash and app path. Its one-minute observation-only
lifetime bounds reuse. Cache lookup precedes all filesystem work: hits and busy
followers read no plist and perform no stat. Cold/expired entries compare
executable/bundle metadata before and after validation, rejecting changes during
validation. A changed app may retain its observation classification until expiry;
AUTH enforcement remains independent. The ownership cache lives in
`Shared/HelperContainingAppCache.swift`, compiled into the extension and app test
host; metrics code is not changed by this PR. Missing evidence and busy validation fall through to normal review.
The 5109 60,000-read admission regression remains required alongside the new
60,000-lookup trust-call regression. Source-level call counts do not substitute
for an installed candidate's trust-anchor log capture.

This helper policy currently recognizes only `knownStoreOwners`. Follow-up:
recognize bundle-ID-named stores from the validated containing app identity,
without requiring a table entry, while retaining explicit expected-team checks
for known identities. Keep the table for product-name aliases; do not add another
vendor-specific helper function. Unknown apps are not covered by this change.

The broader signing-information-before-cache ordering belongs to #203. Forced
revocation and current-date expiry flags are unchanged here and require an
explicit, separately justified policy decision there.

## One combined installed round

Prepare one private candidate from the recorded `release/next` base plus #204 and
#209. Include #203 only after its actual service implementation and separate
trust-policy decision are ready; its current preparatory draft is not ready.
Do not build or notarize an ownership-only candidate. Record exact base, topic
commits, composed source/tree, package hash, build and both runtime identities.

The DEBUG `onQueueAsBarrier(dispatchQueue)` precondition at entry to
`observeCredentialStoreOpen` pins both worker identity and serial execution.
A normal block on a future concurrent queue fails that precondition. The cache's
`.busy` case points to this guard; concurrency migration must revisit its outcome.

Run independent acceptance sections on that single candidate:

- #204: complete Chrome/Claude quit and cold relaunch, one-minute observation,
  no new own-cookie review item; helper-path 5109 storm with near-zero trust-anchor
  lines; passive CPU no higher than a matched `release/next` baseline; separate
  bounded spindump phase with no added file-I/O hotspot; cross-owner protection.
- #209: installed UI responsiveness gate, including menu bar, Dock, notification
  destination delivery, delayed scene/snapshot arrival and Diagnostics refresh.

A failed check blocks its PR, not an unrelated passing PR. Merge only passing
PRs separately, after their exact-head CI passes. Preserve the composed candidate
and all results; do not claim a candidate containing a failed change is releasable.
Use this candidate line for the eventual RC: carry results forward only when the
relevant product code/configuration and measured artifacts remain applicable.
If the candidate changes, record the diff and repeat affected checks rather than
silently treating an older package's evidence as exact-build acceptance.
