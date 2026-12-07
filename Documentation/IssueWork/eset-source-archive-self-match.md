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
5129 package remains immutable. A validated private build will use 5130.
