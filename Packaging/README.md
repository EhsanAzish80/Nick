# Nick installer package

The package installs two applications:

- `/Applications/Nick.app`
- `/Applications/Nick Uninstaller.app`

Nick's Endpoint Security and Network Filter system extensions remain embedded
inside `Nick.app`. The package deliberately does not activate them from an
installer script. Nick's setup walkthrough requests activation, explains each
macOS approval, and verifies that the components are actually running.

## Development package

```sh
./Packaging/build-pkg.sh
```

This creates `build/package/Nick.pkg`. Without an installer identity it is only
appropriate for local testing.

## Signed release package

```sh
INSTALLER_SIGNING_IDENTITY="Developer ID Installer: YOUR NAME (TEAMID)" \
  ./Packaging/build-pkg.sh
```

After building, notarize and staple the package before distribution. The app,
uninstaller, and both nested system extensions must already have valid
Developer ID Application signatures and entitlements before `productbuild`
runs.

The package has no `postinstall` scripts. It only places the two applications
in `/Applications`; all privileged activation stays visible and user-driven in
Nick.

## Published release

Nick 5.2.1 build 5164 uses the exact tested signed package for GitHub, website
and Sparkle downloads. See the [release notes](Release/v5.2.1/RELEASE_NOTES.md),
[checksums](Release/v5.2.1/SHA256SUMS.txt) and
[verification record](../Documentation/Releases/5.2.1-CHECKLIST.md).
Do not rebuild an accepted artifact for publication. The older 5085 commands
below are historical examples, not the next build number. A new candidate must
exceed every distributed public and private build.

## Complete release

`release.sh` performs the complete production sequence: archive, timestamp-sign
Sparkle's nested helpers, verify the app, sign the installer, notarize, staple,
run Gatekeeper validation, and print the Sparkle enclosure signature. Before
notarization it audits the raw installer payload for AppleDouble entries,
verifies the extracted app again, and rejects an invalid or unexpected
installer signature.

```sh
EXPECTED_VERSION=5.1.0 EXPECTED_BUILD=5085 ./Packaging/release.sh
```

Nick's historical Sparkle key is stored in the login Keychain under the
`nick-legacy` account. Keep that key available so existing installations can
authenticate future updates. Never commit or upload an exported private key.

The packaging workflow runs `sign-sparkle-update.swift` with Xcode's Swift
interpreter and keeps its module cache in the task's build directory. It requests the existing item through Security.framework and
feeds it to Sparkle's `sign_update --ed-key-file -` through stdin. It never asks
`sign_update` to open the login Keychain directly, exports a private-key file,
or falls back to generating a key. Credential protection remains unchanged.
Missing-key or signing failures stop the workflow. The helper verifies the
signature against the staged app's `SUPublicEDKey`, checks that the package did
not change, and saves only the public signature, length and hash in
`ReleaseEvidence/sparkle-signature.json`. Existing receipt files are never overwritten.


For v5.1.0, publish the immutable build 5085 package as
`Nick-5.1.0-build-5085.pkg` at:

`https://github.com/EhsanAzish80/Nick/releases/download/v5.1.0/Nick-5.1.0-build-5085.pkg`

Then replace the hosted `https://3nsofts.com/nick/appcast.xml` with
`Packaging/Release/v5.1.0/appcast.xml`. The package must not be modified after
its Sparkle signature and length have been recorded in the appcast.

`release.sh` passes `MARKETING_VERSION` and `CURRENT_PROJECT_VERSION` to the
archive command, so explicitly supplied release values override the project
defaults. Build numbers are monotonic: the next build after the shipped 5085
must be greater than 5085.

## Website and GitHub disk image

Keep Sparkle pointed directly at the signed package. For manual downloads,
wrap that same notarized package in Nick's branded disk image:

```sh
PKG_PATH=/private/tmp/NickBuild-5085/Nick-5.1.0-build-5085.pkg \
OUTPUT_PATH=/private/tmp/NickBuild-5085/Nick-5.1.0-build-5085.dmg \
./Packaging/build-dmg.sh
```

The DMG is a presentation wrapper around the installer—not a drag-to-Applications
image. It is independently Developer ID signed, notarized, stapled, and checked
by Gatekeeper.

The published checksums are recorded in
`Packaging/Release/v5.1.0/SHA256SUMS.txt`. Record hashes for each new artifact before publication. Never replace the bytes
of an already published artifact under the same version and filename.

## Generated release evidence (PR 210)

`release.sh` now creates `BUILD_DIR/ReleaseEvidence` before archiving and refuses an uncommitted or
changed source checkout. Without an explicit `BUILD_DIR`, it requires mounted/writable LaCie and creates
a unique directory under `/Volumes/Lacie/AI-Scratch/codex`. Existing archive/export/package audits remain.
No generated evidence step publishes or changes the appcast. Native producers accept canonical absolute
artifact paths under the approved roots and fixed command forms.

The packaging producer captures the actual notarytool submission JSON and Accepted log, keeps the exact
submitted package bytes, runs stapling/validation/Gatekeeper, and records the final package hash. Apple's
submitted hash and the final stapled hash are linked in `package-finalization.json`. A native notarization
log for a different submission/hash is rejected before stapling. App/extension build numbers and dSYM UUIDs
are read from the actual staged app/archive using `dwarfdump`. Native command stdout/stderr and source hashes
remain local. Skipping notarization produces incomplete evidence, never an Accepted substitute.

`ReleaseEvidence/packaging-manifest.json` is generated automatically. Its `packaging-record` is deliberately
incomplete until tests, exact-head CI and installed protection/performance evidence are available. Existing
final verification in the maintainer's Terminal remains required: generated records are ready for review,
not automatic sign-off or publication authorization.

For future explicitly requested test runs, capture native test evidence in one command, with output on LaCie:

```sh
/usr/bin/python3 -IB Scripts/capture_release_evidence.py test \
  --project "$PWD" --build BUILD \
  --output /Volumes/Lacie/AI-Scratch/codex/UNIQUE-TASK/tests
```

This runs Xcode, records clean source before/after, and preserves the native `.xcresult` summary and every
result-bundle file hash. Counts come from `xcresulttool`, including Swift Testing and skipped tests. A console
XCTest summary can count fewer cases; it is not substituted for the complete native result. This producer
is not run automatically while packaging, and does not install the test app.

Once the installed gate artifacts exist, finalize the record in one command; no hand-written receipt JSON:

```sh
/usr/bin/python3 -IB Scripts/capture_release_evidence.py finalize \
  --packaging-manifest /Volumes/Lacie/AI-Scratch/codex/TASK/build/ReleaseEvidence/packaging-manifest.json \
  --xcode-session /Volumes/Lacie/AI-Scratch/codex/TASK/tests/test-session.json \
  --capture-ci \
  --protection /Volumes/Lacie/AI-Scratch/codex/TASK/protection.json \
  --candidate /Volumes/Lacie/AI-Scratch/codex/TASK/candidate.json \
  --verdict /Volumes/Lacie/AI-Scratch/codex/TASK/verdict.json \
  --output /Volumes/Lacie/AI-Scratch/codex/TASK/final-record
```

`--capture-ci` reads GitHub's native check-run API for the exact source commit. The latest attempt of each
required check must be completed successfully, from the pinned GitHub Actions/SonarQube Cloud app identity. Alternatively supply `--ci-native` with the saved API output.
The test session must match the source commit/build, and modified result bundles are rejected. Protection
uses PR 201's adapted evidence and must equal the exact scorecard/replay sections used in the gated candidate; performance requires its exact candidate-bound release-stage verdict.
Missing required receipts produce an incomplete record and exit 2. Changed provenance or malformed native evidence stops earlier with a nonzero exit. Source logs and the generated private record
retain details; the public Markdown/JSON uses a closed allowlist without private paths or distribution URLs.

The optional `RELEASE_VALIDATION_INPUTS` environment variable lets an existing pipeline provide the same
input paths in one JSON object (`source_commit`, `ci_native`, `xcode_session`, `protection`, `candidate`, `verdict`).
`release.sh` then calls the same finalizer. This is an evidence join, not a release/publish action.
