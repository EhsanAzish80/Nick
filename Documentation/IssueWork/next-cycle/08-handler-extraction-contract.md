# EventHandler extraction contract

Preparation for #208 against `da55157`, before #212/02b routing changes. Refresh this map on the accepted 02b commit before moving code. This is a source review, not a replay-equivalence result.

## Delivery and reply map

The primary subscription is `phase4Events` in `NickExtension/main.swift`. A second target-scoped client receives NOTIFY_WRITE. `EndpointSecurityClient.respondResult` owns the actual ES response API: AUTH_OPEN uses the original requested flags on allow and zero on deny; other AUTH events use allow/deny. Both APIs currently pass `cache: false`. Preserve that behavior; kernel caching is separate #214 work.

Names below omit the common `ES_EVENT_TYPE_` prefix. “Handler queue” means the existing serial `dispatchQueue`; preserve ordering, not merely the same eventual set of findings.

| Event(s) | Current response owner | Work and evidence boundary |
| --- | --- | --- |
| AUTH_SIGNAL | Immediate handler reply | Tamper decision on callback; accepted denial evidence queued; allowed sender context retained for exit attribution |
| AUTH_EXEC | Immediate reply or `RetainedMessage` | Cached enforcement first; optional prelaunch hash on worker; post-response observation on handler queue; process tree, behavior, scans and command classification remain ordered |
| AUTH_OPEN | Immediate reply or credential `RetainedMessage` | Tamper protection first, exact file cache/allowance and credential ownership decisions; gate credential observation before queueing; preserve requested flags and accepted-response-dependent findings |
| AUTH_CREATE | Immediate handler reply | Create-chain/tamper decisions and bounded creation-history evidence; queued follow-up must retain exact target and process identity |
| AUTH_TRUNCATE, AUTH_LINK | `handleProtectedWriteAuthorization`, direct client | Tamper policy plus update lease; queued tamper observation; no new deferred owner |
| AUTH_CLONE | Same protected-write helper | Preserve keychain transfer observation as well as destination tamper decision |
| AUTH_MMAP | Immediate handler reply | Exact cached threat lookup/enforcement; no new background dependency |
| AUTH_COPYFILE | Immediate handler reply | Cached threat and allowance decisions; queued threat/copy correlation |
| AUTH_EXCHANGEDATA | Immediate allow | Queue keychain exchange observation; do not turn observational classification into new enforcement |
| AUTH_RENAME | Direct client reply; storage-registry fast path uses local reply closure | Source/destination tamper + update lease + current strict ransomware checks; cache invalidation and create/rename correlation must stay ordered |
| AUTH_UNLINK | Immediate handler reply | Tamper/lease decision; queued observation |
| NOTIFY_WRITE | No reply; target-scoped write client | Shell-profile write observation; preserve target mute scope rather than subscribing the primary client to all writes |
| NOTIFY_CLOSE | No reply | Copy modified-file identity before queueing; file scan/FIM/remediation and credential transfer correlation on handler queue |
| NOTIFY_RENAME | No reply | Cache invalidation and behavior/ransomware/updater/compiler classification; preserve source/destination and burst scope |
| NOTIFY_UNLINK | No reply | Cache invalidation and removal evidence |
| NOTIFY_FORK | No reply | Immediate bounded process/behavior/pipeline ancestry updates; no foreign process queries on callback |
| NOTIFY_EXIT | No reply | Behavior cleanup; process-tree cleanup follows previously queued classifiers; authenticated Nick app exit classification and queued report |
| NOTIFY_SIGNAL | No reply | Sender context; AUTH_SIGNAL remains owner of enforcement/denial evidence |
| NOTIFY_XP_MALWARE_DETECTED, NOTIFY_XP_MALWARE_REMEDIATED | No reply | Copy Apple security notification data; existing Apple-event reporting path |
| NOTIFY_BTM_LAUNCH_ITEM_ADD, NOTIFY_BTM_LAUNCH_ITEM_REMOVE | No reply | Copy launch-item data; existing Apple-event reporting path |
| NOTIFY_GATEKEEPER_USER_OVERRIDE | No reply | Copy override data; existing Apple-event reporting path |
| NOTIFY_MOUNT | No reply | Copy mount point; record mount diagnostic; invoke scanner's mount scheduling, or record scanner-unavailable |
| NOTIFY_UNMOUNT | No reply | Copy mount point; cancel scanner work for that volume |
| NOTIFY_TCC_MODIFY | No reply | Copy service, affected identity and instigator/responsible facts; queued TCC classification and Apple-code validation |
| Unknown AUTH / NOTIFY | Existing default branch | Unknown AUTH allowed immediately; unknown NOTIFY has no reply. Do not broaden subscriptions as part of extraction |

The preamble also recognizes NOTIFY_EXEC for image remembering, but it is not in this baseline's primary subscription and has no dedicated switch arm. Do not add a subscription just to make an extracted family symmetrical.

## Message ownership and scheduling

- Immediate paths read ES pointers inside `handle`'s autorelease pool and callback-safety scope. Off-queue observations receive copied values; raw ES pointers cannot escape except through the explicit retained owner.
- Credential and prelaunch workers use `RetainedMessage`: one `es_retain_message` in init, one release in deinit. The worker and independent `AuthWatchdogScheduler` arbitrate through `DeferredAuthReply`. Preserve strong ownership until both users are finished; cancellation must release captures.
- Validation/hash computation does not reserve the response. A blocked worker must not prevent the watchdog from submitting its existing timeout decision. Credential re-entry calls `handle` with the retained reply closure; do not bypass that closure when extracting OPEN.
- Exactly one final reply outcome is selected. A communication failure permits the existing single bounded retry with the same decision; “one response attempt” is therefore an inaccurate acceptance criterion. No concurrent response API calls or changed-decision retry.
- Keep watchdog scheduling independent of worker and handler queues. A busy attribution cache returns unknown; it does not wait for another validation. Preserve existing overload and missing-validator behavior.
- Direct client responses in rename/protected-write paths are distinct from the local reply closure. Preserve them during extraction; changing this ownership is separate behavioral work.

## Extraction sequence after 02b

1. Record exact integration commit, client routing, source hashes and deterministic reference receipts. Keep a thin dispatch entry with a copied event context and explicit responder capability; do not pass an unrestricted client to every new family.
2. Extract Apple notifications and volume lifecycle first, then signal/lifecycle, file operations, rename correlation, exec, and credential OPEN. One family per commit. Keep shared mutable state and the serial handler queue on the owner until its concurrency contract is independently established.
3. Keep dependencies narrow: scanner/cache/remediation/FIM for files; tracker/ransomware/updater state for rename; process tree/pipeline for exec/lifecycle; credential gates/correlation/report lock for OPEN; TCC deduplication for privacy. Avoid a new global service locator or a new queue per file.
4. Cross-file Swift extensions cannot read existing `private` members. Do not mechanically widen all members to internal. Prefer a nested collaborator with explicit dependencies or a narrowly scoped owner method; review each exposed capability.
5. Compare each extraction's receipts before proceeding. If behavior diverges, revert that family and preserve the failing fixture. Do not combine extraction with new policy, early-return, client-delivery or cache changes.

## Required replay oracle

For every subscribed event and fast/failure/deferred branch, compare: event order, exact process/image and file identity, allow/deny, OPEN authorized flags, reply outcome/retry count, cache allowance consumption/invalidation, ordered findings (rule, tier, severity, context), and durable outcomes. Normalize only nondeterministic IDs and clocks explicitly listed by the fixture schema; never normalize decisions or evidence away.

Include worker-first, watchdog-first, communication failure/retry and terminal failure; matched/nonmatching tamper leases; stale file cache and one-time allowances; create-to-temp-to-final ordering; close/copy/keychain correlation; queued exec/open before exit cleanup; duplicate and overlapping mount/unmount; unavailable scanner/identity and overload. Missing, duplicate or extra fixture rows must fail the oracle.

Existing `DeferredAuthReplyTests`, `DeferredAuthOwnershipAuditTests`, `ProcessTreeBoundsTests` and credential/rename policy tests are safeguards, not a complete EventHandler receipt replay. #201's installed protection adapters are also not a substitute for this extraction oracle. Do not mark equivalence or installed performance acceptance complete until the real before/after receipts and #201 gate exist.

## Status

No event code moved, subscriptions changed, reply policy changed, protection settings changed or installed app updated. The map makes extraction reviewable while preserving the agreed dependency order. Full extraction, production replay and installed gate remain pending.
