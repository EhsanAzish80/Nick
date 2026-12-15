# Source-match correction: final release scope

## Concrete problem

The 5148 diagnostic source archive is 17,029,120 bytes and has SHA-256 `9b3d59fffaafb76bd9cd8fb133fe27dcf78bd2f9fb1f0a6a1ffed732a67dbf8a`. It contains Nick's own YARA source and exceeded the old 16 MiB reconsideration bound. Raw scanning found 30 matches: 27 came from eight exact reviewed YARA source sections. Three contextual heuristics remain in detector implementation/documentation: `nick_email_office_macro_dropper`, `macos_launchagent_install`, `macos_browser_credential_theft`. The accompanying attribution JSON records the original investigation.

## What ships

The detector correction and new remediation identity fields remain. The correction admits only bounded, exact digest-pinned source snapshots and a full rescan of the masked content. It does not trust an archive name, directory, outer archive digest, signer, copied rule metadata or extension. Additional rule eligibility comes only from the exact immutable source bytes used for compilation. All 27 corrected rules retain standalone and valid mixed-tar positive controls. Independent payload signatures must still surface, including when added alongside reviewed source. Contextual hints remain in scan results; the existing verdict policy is unchanged. This is not a promise that arbitrary source archives are safe. Deep Scan may still report medium context-dependent hints when no verified development context applies.

Ordinary descriptor scans go directly through libyara before optional reconsideration. Reconsideration has one process-wide non-waiting slot, a 64 MiB input limit, at most eight source copies and 64 candidates, and the existing ten-second scan budget. Its two bounded buffers can add about 128 MiB; that is not a total-process footprint claim. Device/inode/size/mtime/ctime are checked around reading and reconsideration. Changed, unknown, oversized, contended or timed-out evidence retains raw findings. No work moves onto the ES reader.

New automatic remediation reports preserve the already-scanned SHA-256 and source event ID even if quarantine fails. App conversion retains those fields. Optional fields decode older records without inventing hashes. This adds no extra file read or signature validation to the event path.

## Deliberately deferred from this release

The new Recheck Detection UI, negative-scan resolution endpoint, exact-timestamp companion pairing and legacy journal recovery are removed from this PR. The successful installed reassessment path was never verified. On 5150, the old failure still lacked a digest, and the original detector event had already disappeared from both retained event files. Refusal to certify a negative was appropriate; another installer cannot recreate missing evidence. The operator explicitly dismissed that one stale finding. No live record is rewritten or recreated by this closeout.

The original failure, diagnosis and private 5149–5151 artifacts remain in the diagnostic archive. A future reassessment feature requires its own reviewable scope, durable evidence design and successful installed acceptance. No follow-up PR or installer is created automatically here.

The final code no longer reads the privileged event journal for legacy resolution, offers Recheck Detection, appends verified-negative resolution actions, or provides a new cache-bypass/negative-certification API. Existing quarantine/review/dismiss actions and the already merged #220/#223 behavior remain unchanged. Original incident JSON and histories are not migrated or cleared.

## Validation and release closeout

The 5151 source containing the correction passed all 27 standalone/mixed-payload controls and raw product gates. The closeout reruns native tests and the raw built-product gate against the narrowed PR; its results must be recorded separately. Earlier installed reassessment is not relabeled as a pass.

The final candidate must match `release/next` after an explicit merge decision on this narrowed PR. Test only the removal of the deferred UI/API and the retained source-correction/reporting delta not already covered by 5151's accepted #220/#223 checks. One installed round; failure blocks, inconclusive defers, no automatic rebuild. No public release or expansion into #203 or other development PRs is authorized by this closeout. Main, appcast and website remain unchanged.

Closeout validation: **1,341 passed, three skipped, zero failures** (1,344 total), first full run. Result: `/Volumes/Lacie/AI-Scratch/codex/Nick222-Closeout.mWr7LVwA/Full.xcresult`. All 27 standalone/mixed-tar positive controls remain passing. The raw built-product gate scanned 34 executables with zero matches and no exemptions. The pinned-source evidence implementation is byte-identical to private 5151; only the reassessment-only completeness flags were removed from that surrounding engine API. No installed history action or installer was performed by this closeout.
