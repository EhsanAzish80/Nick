# #221: bounded source reconsideration and verified rechecking

The 5148 source archive is 17,029,120 bytes, just above the former 16 MiB reconsideration bound. Its raw credential-harvest match came from source text; the source-provenance correction was never attempted. The exact archive is regenerated from commit 95b3e66ab0e446dc0bdc8fe11d7b93b6e9b01dda in memory and SHA-256 checked in the regression. Tests do not open the installed scanner's blocked archive or extract or execute its contents.

## Scanner correction

Ordinary descriptor scans now use libyara's descriptor path without allocating a whole-file snapshot. Only affected raw findings enter optional source reconsideration. A process-wide, non-waiting semaphore limits this to one operation across engine instances and memory/descriptor entry points. The input limit is 64 MiB, so source reconsideration adds at most two bounded buffers (approximately 128 MiB); this is not a total process-footprint guarantee. Previously up to sixteen concurrent descriptor scans could each allocate a snapshot and its masked copy even below the old 16 MiB bound.

Exact reviewed source spans, candidate/copy limits and full-rule rescanning remain in force. There is no outer archive hash, directory, signer or extension exemption. Independent raw matches remain visible, and appended credential-harvest content still matches. The descriptor's inode, device, size, mtime and ctime are checked after reading and after reconsideration. Changes, contention, exhausted time, oversized inputs and failed rescans retain the raw finding. The existing ten-second scan budget includes reconsideration; no work moves onto the ES reader.

## Persistent findings

Simple and Advanced details provide an explicit Recheck Detection action. The extension bypasses a stale cached result, hashes and scans the opened object, and refuses successful reassessment unless the exact recorded SHA-256 still matches, all discovered rule files compiled in the ruleset actually used, scanning finished and no pattern or hash finding remains. No allow-once entry or suppression rule is installed.

A legacy remediation record without a digest is eligible only when a companion endpoint detection provides one unique digest for the same path, rule title and exact signal timestamp. Missing or conflicting evidence is inconclusive. A successful recheck uses the existing incident-action authorization before appending a resolved action. Original alert JSON, evidence, failure actions and occurrence counts remain recorded. An intervening occurrence prevents resolution. Other incidents are not automatically resolved; each retains its own authorization and evidence check.

## Installed acceptance, before any candidate build

Use one private candidate containing this fix plus #220. Record its integration hash and unused build number. Pass requires:

- both extensions match the candidate;
- rescanning the recorded archive no longer produces the source-only credential finding;
- rechecking each of the two existing records resolves attention while retaining original evidence and adding the verified resolution;
- changed or unreadable content, missing companion digest, incomplete rules and a remaining match do not resolve a finding;
- no protection setting, history clear, allowlist or allow-once action is needed.

Failure blocks this PR. Inconclusive installed evidence defers this PR; it does not trigger another build. No merge or public release is part of this round. The focused native tests establish scanner and lifecycle behavior; they do not establish installed XPC/UI success.

## Current outcome and build disposition

The focused native run passed 75 tests, including exact archive hash, descriptor/memory parity, appended payload retention, complete-rule requirements, stale-cache bypass, and preservation of legacy failure evidence. The full bundled-rule scan also exposed additional matches after the original credential self-match was removed. These include family signatures as well as behavioral rules. They are deliberately retained; the exact archive is **not certified clean** by this patch, and the recheck consequently refuses to resolve its findings.

Therefore #221 remains open and this PR remains draft. Do not build another candidate on the assumption that the archive warning is solved. The next code decision needs a separate review of the remaining rule-source self-matches and mixed-payload safety. Increasing this input bound or clearing the incident alone cannot close #221. No installed validation has been claimed and no live incident was changed.

Final-head validation: 111 native Xcode tests passed with zero failures across YARAEngineIntegrationTests, EndpointFileScannerTests, IncidentStorePersistenceTests, BehaviorIncidentPresentationTests and ExtensionXPCClientIncidentTests. Result bundle: `/Volumes/Lacie/AI-Scratch/codex/Nick-221.u4LtZLAf/Head.xcresult`. This verifies the partial correction and fail-closed recheck, not closure of the full archive case.
