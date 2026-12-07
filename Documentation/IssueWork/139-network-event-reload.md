# Issue 139: asynchronous network-event reloads

## Confirmed path and scope

`NetworkProtectionManager` is MainActor-isolated. Its view, explicit-refresh
and filesystem-notification entry points previously called
`NetworkBlockEventStore.readValidatedEvents` inline. That reader synchronously
reads both snapshot and journal, decodes JSON, deduplicates and sorts events.
Slow disk access or decoding therefore occupied the UI thread.

This is a concrete blocking path, not proof of the historical minutes-long
stall's sole cause. The older #51 warning report and the current synchronous
fixture-decoder warnings are not established as this path's symptoms.

## Change and invariants

- Read and decode on a utility serial queue, with an autorelease scope.
- Keep one active read and one coalesced follow-up per manager.
- Publish the resulting snapshot and run unchanged ingestion on MainActor.
- Failed reads do not bootstrap the durable cursor or acknowledge events.
- Clearing history invalidates a read already in flight.
- Preserve the store reader, network verdicts, event retention, durable
  acknowledgement, incident evidence, trust and suppression policy.

## Validation and remaining work

Xcode on Mac Studio, 2026-12-07: 3 new NetworkEventReloadTests, 27 existing
NetworkProtectionPolicyTests and 13 Step9NetworkIncidentPolicyTests passed,
43 total with zero failures. The new tests hold a background read while
MainActor accepts 500 reload requests, check two reads deliver both fixture
events once, reject a stale pre-clear snapshot and preserve failed-read
bootstrap behavior.

Installed activation validation and broader #139/#51 closure remain pending.
No settings, installed app, main branch or public release changed.
