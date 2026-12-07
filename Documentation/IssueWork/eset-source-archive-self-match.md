# ESET rule-source archive self-match

Observed on installed 5128 while preserving private 5129 source. Archive SHA-256
`98bcc35f96d49b2692c3da5bb87f0a711e43910907bd5e6e81389ee9a4d8d4bc`
is the exact in-memory Git archive of commit `e1c054910dc462804ccd95966ebc4cc4a61236c5`.
All matching ESET Keydnap downloader/backdoor string offsets fall inside
`Rules/families/eset.yar`. No malware sample was downloaded or executed.

The fix preserves the upstream detection conditions and signature severity.
It extends the existing bounded source recheck to the exact reviewed 3,524-byte
ESET rule-source section, SHA-256
`0cfadb49a24ec99b60ab6c1928b208becc73792c301f4ca7953f9484cff5b0b2`.
Only the two named ESET matches and the pre-existing credential heuristic are
eligible for reconsideration. Other signatures keep their raw verdicts. The
remaining bytes are rescanned before removing any affected verdict.

No path, extension, signer, process identity, archive name or outer-file hash
receives trust. No archive is extracted. Unknown/modified source, exceeded
16 MiB / 64-candidate / 8-copy limits, exhausted scan time and rescan errors
retain raw detections. File and memory paths use the same snapshot and checks.
Existing per-file timeout, scanner slots, protection settings, incident history,
revocation policy and cross-volume quarantine behavior remain unchanged.

Native regressions cover the exact archive plus raw evidence, standalone inert
markers, source+payload concatenations, benign and mixed TAR members, both known
source sections together, altered/truncated source, independent signatures,
resource bounds and descriptor/memory equivalence. Descriptor fixtures are
unlinked while empty before writing, and no triggering archive is written.

Validation pending Xcode and independent CI corpus/product gates. The existing
5129 package remains immutable. 5130 was notarized but withheld after a packed-payload negative-pattern regression was found; the corrected private candidate will use 5131.

Review follow-up: the packed Keydnap rule can be hidden by its negative string
inside the reference source. The recheck now surfaces that canonical rule
(signature class plus pinned upstream logic hash) when it becomes visible.
Its positive markers are non-zero ASCII, so zero-filling cannot synthesize them.
Arbitrary newly matching rules are not surfaced: a zero-header negative control
proves the replacement bytes cannot invent unrelated detections. Original
unrelated matches are preserved, and results are deduplicated by rule/namespace.
The failing single-test Xcode receipt is retained before the correction, followed
by mixed concatenation/TAR and descriptor coverage for the packed markers.

Scope limit: the full repository archive also matches other source/development
patterns. This fix does not promise that complete repository archives are clear.
Those other verdicts remain unchanged and are recorded separately for review.

Local validation of the corrected candidate: all 28 YARA integration tests
passed in Xcode on the Mac Studio at 15:55 Istanbul time on December 7, with
zero failures/skips. The packed negative-pattern case first failed in Xcode,
then passed for concatenated data, real TAR members and opened descriptors.
A zero-header control remains absent, and existing matches are not duplicated.
CI corpus, shipping-product and full-suite validation remains the final gate.
The corrected private artifact uses 5131; 5130 is retained as `.pkg.withheld`.
