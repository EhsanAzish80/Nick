# #221: bounded source reconsideration and verified rechecking

## Cause and byte attribution

The 5148 source archive is 17,029,120 bytes, just above the former 16 MiB reconsideration bound. Its exact SHA-256 is `9b3d59fffaafb76bd9cd8fb133fe27dcf78bd2f9fb1f0a6a1ffed732a67dbf8a`. Tests regenerate it from commit `95b3e66ab0e446dc0bdc8fe11d7b93b6e9b01dda` entirely in memory. They never open the installed scanner's blocked archive or extract or execute its contents.

The initial bound correction exposed further source matches. A diagnostic linked against the vendored libyara mapped matched string offsets to tar members, then rescanned after zeroing only eight exact digest-verified rule-source sections. Thirty raw rule matches become three contextual heuristics; 27 source self-matches disappear. See `2026-12-15-source-match-attribution.json` for the reviewed source hashes and member attribution. The standalone diagnostic and full offset record remain on LaCie in `Nick-222-remaining.LCPkRMQ1`.

The remaining rules are `nick_email_office_macro_dropper`, `macos_launchagent_install` and `macos_browser_credential_theft`. Their strings occur in Nick's detector implementation, documentation and tests. They remain in the scan result. The existing verdict policy treats the two medium behavioral rules as context-dependent; the Office rule is also context-dependent and its attachment formats do not include tar. This change does not weaken or edit that policy. Deep Scan can still classify the two medium heuristics as suspicious when it has no verified development context; this patch deliberately preserves that contextual coverage rather than declaring the entire archive universally safe.

## Scanner correction and limits

Ordinary descriptor scans use libyara's descriptor path without allocating a whole-file snapshot. Only affected raw findings enter optional source reconsideration. A process-wide, non-waiting semaphore limits this to one operation across engine instances and memory/descriptor entry points. The input limit is 64 MiB, so source reconsideration adds at most two bounded buffers (approximately 128 MiB); this is not a total process-footprint guarantee. Previously up to sixteen concurrent descriptor scans could each allocate a snapshot and its masked copy below the old 16 MiB bound.

Eight reviewed source sections are pinned by byte length and SHA-256: four community files (stealers, ransomware, adware, backdoors) and four family files (ESET, Neo23x0, SEKOIA and Volexity). The 64-candidate and eight-copy limits remain unchanged. Source changes fail closed until reviewed and repinned. No outer archive hash, directory, signer, extension or archive member name grants an exemption.

For the six newly covered sources, a rule's namespace is eligible only if it was compiled from a bounded, immutable snapshot with the pinned source digest. Matching the filename, rule name or copied `logic_hash` metadata is insufficient. The compiler receives those exact snapshot bytes. This happens during lazy rule compilation, never per event. The three earlier source-correction rules retain their existing compatibility behavior.

The full rule set rescans the masked bytes. Original independent findings are retained. A newly revealed match is admitted only from digest-verified compiled source, or the previously reviewed packed-Keydnap rule, so a real payload hidden by source-only negative markers can surface without inventing evidence for arbitrary zero-matching rules. Every corrected rule has an independent inert positive control, tested alone and inside the same archive. These are marker bytes, not executable samples.

The descriptor's device, inode, size, mtime and ctime are checked after reading and after reconsideration. Changes, contention, exhausted time, oversized inputs and failed rescans retain raw findings. The existing ten-second scan budget includes reconsideration; no work moves onto the ES reader. Larger archives, more than eight verified source copies, or unknown rule revisions can conservatively retain a source warning. This patch is not a general archive extractor or deobfuscator.

## Persistent findings and history

Simple and Advanced details provide an explicit Recheck Detection action. The extension bypasses a stale cached result and hashes and scans the opened object. Resolution requires the exact recorded SHA-256, a completed scan using a complete compiled ruleset, no remaining signature (at any severity), no actionable file detection and no applicable mail-attachment finding. Contextual behavior hints remain recorded. No allow-once entry, suppression rule or persistent trust is installed.

New remediation reports retain the already-scanned SHA-256 and source event ID, including quarantine failures. Legacy records can use the existing exact companion lookup or request bounded evidence recovery from the root-owned journal. Recovery requires the exact failure path, title and timestamp, exactly one preceding threat event within one second, and agreement among every retained digest for that path and title. It rejects missing, ambiguous, malformed, incomplete, oversized or changing journal evidence. It does not replay acknowledged events. The receipt is transient; only an explicitly authorized successful fresh scan appends a resolution containing the recovered finding and source event IDs. Missing or conflicting evidence is inconclusive. A successful recheck uses the existing incident-action authorization before appending a resolved action. Original alert JSON, evidence, failure actions and occurrence counts remain recorded. An intervening occurrence prevents resolution. Other incidents are not automatically resolved; each retains its own authorization and evidence check.

The resolved Simple copy says the recorded content was re-scanned, the original evidence remains, and the file was not moved or deleted. Advanced details label the earlier quarantine failure as history. Raw JSON remains the original evidence, including the original recommendation. A verified resolution does not assert that the file never contained suspicious strings or that future modified content is trusted.

## Installed acceptance, before any candidate build

Use one private candidate containing this fix plus #220. Record its integration hash and unused build number. Pass requires:

- both extensions match the candidate;
- the recorded archive has no source-only signature or actionable file detection; contextual hints may remain;
- rechecking each of the two existing records resolves attention while retaining original evidence and adding the verified resolution;
- changed or unreadable content, missing companion digest, incomplete rules, a remaining signature or actionable detection do not resolve a finding;
- Simple and Advanced show the current recheck outcome and retain the earlier failure as history;
- no protection setting, history clear, allowlist or allow-once action is needed.

Failure blocks this PR. Inconclusive installed evidence defers this PR; it does not trigger another build. No merge or public release is authorized. Unit tests establish scanner and lifecycle behavior, not installed XPC/UI success. No live history has been modified.

## Validation

- Full native `NickTests`: **1,330 passed, three skipped, zero failures** (1,333 total); no runtime warnings in the result summary. Result: `/Volumes/Lacie/AI-Scratch/codex/Nick-222-remaining.LCPkRMQ1/Full.xcresult`.
- Final test-only strengthening: **32 YARA integration tests passed**, including all 27 standalone and valid mixed-tar positive controls, exact archive hash, descriptor/memory parity, all eight changed-source proofs, spoofed compiled-rule metadata, independent signatures, zero-fill guard, copy/candidate limits and timeouts. Result: `TarMembers.xcresult` in the same directory.
- The full suite covers reassessment refusal for surviving signatures, actionable findings, mail context, changed hashes, partial rules and incomplete scans, and preservation of the original legacy alert JSON and evidence after resolution in an isolated test store.

The code-side blocker identified in the first draft is corrected. Installed reassessment remains unverified; #221 and #222 remain open, and the PR remains draft. No installer or live incident mutation was performed for these checks.

CI follow-up: run 49482909106 passed the benign corpus, builds and native tests but caught `SIGNATURE_BASE_OSX_Backdoor_Evilosx` in the test executable. Some new positive controls were stored as Base64, which itself reproduced that rule's encoded-command pattern. The controls now use hexadecimal storage and decode to exactly the same 27 byte sequences. All 32 YARA tests pass again and a raw vendored-libyara scan reports zero matches in the rebuilt test executable. No detector rule, product policy or CI gate was changed; the corrected head must pass CI before private 5149 is built.

## 5149 installed blocker: evidence linkage correction

The operator's read-only collector established that the remaining legacy failure has no digest or companion incident. Its original detector evidence survives in the protected journal, 19.759 ms before remediation; exact signal-timestamp equality cannot pair them. The reason the companion incident disappeared is not established.

The follow-up carries event IDs and digests into new failed-remediation reports, and adds the explicit read-only recovery described above. Recovery reads only the fixed root-owned regular journal (no symlink, no group/world writes), at most 8 MiB, single-flight on a utility worker, with inode/size/mtime/ctime stability checks. It never opens the archive. The subsequent fresh scanner still requires the recovered original digest and the existing complete-rule, signature, actionable-content and mail gates. No archive hash allowlist or timestamp-only resolution is introduced.

Tests use isolated incidents and synthetic journal records with the exact reported timing, a same-hash later event, conflicting digests, missing/excess candidates, incorrect failure times, partial/oversized journals, acknowledged evidence, legacy decoding and the app conversion boundary. Recovery alone changes no incident; authorized resolution preserves the original alert and evidence. No live history actions, installer, merge or release are part of this follow-up. The failed 5149 criterion has a concrete code correction; a future installed round requires the user's decision. Inconclusive remains defer, without an automatic rebuild.

Final linkage validation: **80 focused Xcode tests passed, zero failures**, covering incident persistence, quarantine compatibility/recovery, fresh scanner refusal and all 32 YARA integration tests including the 27 mixed-payload controls. Result: `/Volumes/Lacie/AI-Scratch/codex/Nick222-Linkage.4nCPHtq1/Final.xcresult`. Both the app and extension compiled from the changed source. This does not establish installed XPC/UI acceptance.
