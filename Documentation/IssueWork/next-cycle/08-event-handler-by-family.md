# Split the Endpoint Security handler by event family

> Current status (13 December 2026): Deferred plan; no active implementation PR. Reopen only when code exists. The checklist below is the retained design/evidence record.

Immediately after 02b, extract event families on that exact routing baseline. This precedes 02c and 03. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Make the Endpoint Security handler reviewable by separating exec, file, credential, rename and signal processing. Build 5139's handler is 3,237 lines. Record the dispatch and reply contracts before moving the first family.

## Implementation

1. Map each subscribed event to its handler, response type, queue and evidence path. Record who owns a retained AUTH message, including timeout and overload handling.
2. Capture reference results from the integration base with deterministic replay fixtures. Include ordered create/rename sequences, immediate replies and deferred responses where the watchdog or worker finishes first.
3. Extract one family per reviewable commit. Keep the entry point, response owner and queue handoffs visible. Run the same fixtures after each extraction.

## Acceptance

- [ ] Reference and candidate produce identical allow/deny decisions, authorized flags, ordered findings and durable outcomes on every replay.
- [ ] Every AUTH path selects exactly one final outcome; only the existing bounded same-decision communication-error retry is permitted. Existing deferred-ownership and watchdog regressions pass.
- [ ] Full Xcode suite and exact-head CI pass. The installed candidate clears the performance and protection checks for the affected paths.

## Evidence and rollback

Attach the event-to-handler map, a redacted before/after comparison and test totals for the tested commit. Revert the affected extraction if its replay diverges, then rerun that family and the full equivalence suite.

## Preparation

See the [event, reply-ownership and extraction contract](08-handler-extraction-contract.md). Refresh it against accepted 02b routing before moving the first family; preparation does not satisfy replay or installed-validation acceptance.
