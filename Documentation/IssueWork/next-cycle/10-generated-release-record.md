# Generate the release evidence record

> Current status (13 December 2026): Work in progress; merge and release acceptance remain incomplete. The checklist below is the retained design/evidence record.

Release tooling track. Start after private-cycle closeout, alongside 09 and the extension work. Consume the published 01 schema when available. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Make the release record reproducible from the artifacts that are actually tested and signed. The maintainer supplies the change summary, known limits and release decision.

## Implementation

1. Reuse the existing packaging and verification outputs. Key the record to the commit, build number and final stapled package SHA-256. Associate the app and extension symbols by UUID.
2. Collect notarization and stapling receipts, Gatekeeper assessment, exact-head CI results, Xcode totals including skips, and installed protection and performance scorecards. Validate the build and artifact identity wherever evidence is joined.
3. Generate a deterministic private manifest and a public Markdown summary with an explicit field allowlist. Keep publication and distribution as separately authorized release steps.

## Acceptance

- [ ] Two runs over the same archived candidate and inputs produce identical records.
- [ ] Missing evidence, mismatched hashes or a CI run from another commit mark the record incomplete and block sign-off.
- [ ] The public summary omits private paths, machine identifiers, raw incidents, credentials and distribution links for private builds.
- [ ] Offline fixture tests cover a complete record and each failure case. CI passes on the proposed head.

## Evidence and rollback

Attach a sanitized sample, its input inventory and the result for a deliberately mismatched fixture. If a generated record is wrong, retain its source receipts and use the documented manual verification process until the generator passes.

## Offline implementation checkpoint

`Scripts/generate_release_record.py` now joins pinned local receipts into deterministic private JSON,
allowlisted public JSON and Markdown. It has no build, signing, network, upload, appcast or release action.
The manifest supplies version/channel, exact build/commit/package identity, package path, required CI names
and a path/SHA-256 for each required receipt: notarization, stapling, gatekeeper, CI, Xcode, symbols,
protection and performance. A fresh output directory is required. Missing evidence emits an incomplete
record and exit 2; complete inputs emit exit 0 without authorizing publication.

Every receipt has `kind`, `complete`, `identity` (build, commit, installer_sha256), non-empty `sources`
(path/SHA-256 pairs) and `payload`. Pin the native producer output as the first source. For notarization,
stapling, Gatekeeper, CI, Xcode and symbols, that decoded source must equal the payload. Notarization
requires an Accepted log with the same package SHA-256 and job ID. Verification receipts contain exit_code
and installer_sha256. CI payloads contain exact required runs (name, head_sha, status, conclusion). Xcode
payloads contain total/passed/skipped/failed. Symbol payloads contain Nick/NickExtension/NickNetFilter
binary_uuids and dsym_uuids maps by architecture; all pairs must match.

Protection payloads point to `adapted_evidence` from PR 201. Performance payloads point to `candidate` and
`verdict` from PR 201. Each path must be a pinned source. PR-only performance passes cannot substitute for
a release-stage candidate and passing verdict tied by the canonical candidate digest. Private paths,
raw receipt extensions, machine identifiers and distribution URLs never enter the public field allowlist.
Human change summaries and known limits remain separate reviewed prose.

These local hashes establish consistent archived inputs, not authenticity of arbitrary supplied claims.
The generator does not contact Apple or GitHub or independently repeat signing/notarization operations.
Producer adapters in the packaging pipeline must supply genuine native outputs and association receipts;
retain the existing manual verification until that integration is validated. No production sign-off is
claimed from the synthetic test receipts.

```sh
/usr/bin/python3 -B Scripts/generate_release_record.py \
  --manifest /Volumes/Lacie/AI-Scratch/codex/TASK/record-input.json \
  --output-dir /Volumes/Lacie/AI-Scratch/codex/TASK/generated-record
```

Validation: eight new offline tests pass for determinism, privacy allowlisting, every missing receipt,
changed sources/package, wrong-head CI, failed Xcode results, dSYM mismatch, wrong-package notarization,
PR-only gate rejection and duplicate JSON. The branch's complete Python suite passes 62 tests.
Remaining: connect real packaging receipt producers, add a sanitized archived sample and verify exact-head CI.


## Packaging integration checkpoint

`Packaging/release.sh` now calls the native producer in `capture_release_evidence.py`. Source must be clean
before/after archive. The producer records actual notarytool submission/log, pre-stapling bytes and final
package association, stapler/Gatekeeper/signature output, and each app/extension binary/dSYM UUID pair.
Default build output is a unique mounted LaCie directory. Existing manual Terminal verification remains.

Native Xcode and exact-head GitHub producers feed the finalizer. Xcode sessions preserve all result-bundle
file hashes and use native summary totals (including Swift Testing and skips). Latest CI attempts are selected
by exact commit/name. Direct CLI flags or pipeline input paths replace hand-written receipt construction.
The finalizer validates all inputs through the deterministic generator, emitting a private and allowlisted
public record. Neither complete data nor successful command capture authorizes sign-off/publication.

The native integration is exercised with synthetic command outputs: successful changed-hash stapling chain,
wrong-package rejection before staple, skipped notarization, dirty/changed source, dSYM mismatch, latest CI
failure, native test counts, complete producer-to-record join and modified xcresult rejection. Python suite:
76 tests pass. `zsh -n Packaging/release.sh` passes. A real new packaging/notarization run is intentionally
pending the next authorized candidate build; no installer was built or submitted for this tooling work.

The required CI producers are pinned to GitHub Actions and SonarQube Cloud's actual app identities, not
only check names. A same-named unrelated app cannot substitute a success. Retries cannot overwrite the
retained submitted package. Sanitized synthetic public/incomplete examples and their fixture-source hash
inventory are in `Validation/ReleaseRecord`; they are examples only, not evidence for a production build.

Native execution is restricted to fixed command forms with typed canonical-path/profile/job-ID/build operands.
Lexical confinement occurs before filesystem resolution/probing, with a second guard against symlink escapes.
All native integration fixtures exercise that same command validator; outside/relative/option-like paths and
unrecognized commands are rejected. These guards address the new-head Sonar input-validation findings.

The release record also requires the attached protection sections to equal the scorecard/replay sections
actually used by the passing candidate gate. A different observation from the same build is rejected.


## Real archive layout validation

A read-only check against the preserved private 5139 archive found that the producer
looked for executable-named dSYM bundles. Xcode emits `Nick.app.dSYM` and
`com.ehsanazish.nick.NickExtension.systemextension.dSYM` (likewise NickNetFilter),
with the executable name retained inside `Contents/Resources/DWARF`. The producer
now resolves the exact product-bundle name. A corrected synthetic archive fixture
reproduced the missing-file failure before the fix; an explicit three-component
regression prevents the former fixture assumption from returning. No fallback
search or relaxed UUID/build validation was added.

Validation: 23 focused release-tool tests and all 77 Python tests passed. The focused
release tests now run in CI. Repository validation, whitespace checks and release
script syntax passed. Native `dwarfdump` matched all three real 5139 component pairs
on arm64 and x86_64; binary and DWARF hashes matched the preserved archive inventory.
The archive inventory and symbol-catalog hashes were first checked against their
preserved status record. Native command outputs and a diagnostic-only summary are
retained locally. Archives, installers and installed protection were not changed.

This exercises real archive paths and symbol parsing, not a complete packaging or
release-record run. The old 5139 build used a documented composed source tree; this
check does not invent a single-commit association or substitute it for the next
exact-head candidate. In particular, archive binary hashes must be compared with
the archive inventory, rather than the separately signed packaged-binary catalog.
The next authorized candidate still needs the full packaging/receipt join and
installed protection/performance evidence. No signing, notarization, upload or
publication was performed.
