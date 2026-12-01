# Issue #168 — YARA rule source self-match

Separate branch: `fix/issue-168-rule-source-archive`, based on the next-release integration branch. The focused scan correction is implemented locally; post-change Xcode regressions passed. No rule severity, trust setting or general quarantine policy changed.

## Verified byte provenance

The in-memory git archive of source commit `a5714480e56510918acb0d033e2f9da1e181946c` matches the quarantined SHA-256 `6aa05384a0f5574f6c598ede5b96e5725582a22ebe27d84c78750cb3c75ad371`. Byte inspection finds the archive-command literal only in `Rules/community/macos_stealers.yar`, member offset 4195 / archive offset 11737187, length 27. The upload-command literal occurs only in that same member at 4251 / 11737243, length 12. No archive file was restored or written. Evidence is local under ignored `build/IssueValidation/168-source-archive/literal-provenance.json`. These are literal byte offsets, not recovered libyara callback match offsets.

## Regression preparation

A new Xcode characterization test reconstructs the exact archive in memory, checks its SHA-256 and rule-source byte range, and exercises the shipped libyara pipeline against the standalone source and archive. It currently expects the existing false-positive behavior; this is a baseline characterization, not a fixed-behavior acceptance test. The user ran the class through Xcode at 14:54:41 local on December 1: all 11 tests passed, zero failures. The new characterization passed and printed the exact verified archive SHA and source byte range `11732992..<11737382`. This proves the current false-positive behavior; it is not a fixed-behavior pass. The pasted Xcode output is preserved locally. Native control still reports a locked Mac despite the user confirming it is unlocked; no CLI test run was substituted.

## Scope constraints

- No blanket archive, rule-source, repository-name or developer-tool exemption.
- Keep standalone harvesting payloads, malicious archive members and mixed archives detectable.
- Re-encoding the shipped rule's strings would not fix the already-identified archive bytes and cannot satisfy the known-archive regression by itself.
- A global “contains rule source” negative condition is unsafe: an attacker could add the benign source to a malicious file.
- Establish per-match/source context before choosing an exception. Any bounded archive handling must preserve matches outside benign source content and account for malformed, nested and oversized input.

No tested fix, PR merge, release, installer or public sample upload is claimed.


## Scoped correction and validation

Only `macos_stealer_credential_harvest` matches declared as behavior are reconsidered. The scan locates complete 4,390-byte spans with SHA-256 `b9580fa55be3fc7c6054bf0f49466a5b24fd22f65730ac605e4b6e29568cfeb5`, the exact benign source implicated above. A temporary equal-length buffer replaces only those verified bytes with zeroes, then re-runs the rule set. The affected heuristic is removed only when it no longer matches outside those spans. Original family/signature and unrelated-rule matches remain untouched, even within the verified source. This is content provenance for a fixed benign reference, not trust in the enclosing file, extension, archive format, repository name or signer.

There is no extraction/decompression or recursive member traversal. Both file and memory scan routes share the correction. File reads are capped at the limit plus one byte and reject changed size/identity/modification attributes during the recheck read. Only already-matching inputs incur this additional work. The scan admission semaphore remains held across the recheck.

Bounds: 16 MiB input, 64 candidate markers, eight complete verified source copies, and the remaining ten-second libyara scan budget. Unsupported/modified source, exhausted bounds, read failure, insufficient time or second-scan failure retain the original finding. The correction does not cover arbitrarily large source archives; this conservative limit is explicit. At most one bounded temporary masked copy is made per admitted recheck.

The app compile succeeded with the final bounded-read safeguard. The user-run Xcode class `Test-Nick-2026.12.01_15-02-36-+0300.xcresult` passed all 16 tests, zero failures/skips/runtime warnings, independently verified from the result bundle. It includes exact known-archive/raw-rule evidence, standalone payloads, both source/payload orders and repeated source copies, a mixed two-member tar, modified-source negatives, unrelated signature preservation, size/copy/candidate limits, untouched outside bytes, and file/memory route agreement. Synthetic payload bytes are inert and base64-encoded in the test binary; nothing executes or reads credentials. The before/after result bundles, tested source hashes and compile log are preserved locally. CI and future combined-candidate installed validation remain separate gates; installed 5122 does not contain this change. No merge or public release.
