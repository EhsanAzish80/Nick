# Nick 5.1.7 (build 5132)

## Notifications and responsiveness

- Apply notification severity thresholds before delivery, while retaining essential protection notices and incident evidence.
- Refresh pending and delivered digest counts without duplicate alerts, resetting the original window, replaying sound or recreating dismissed entries.
- Recognize narrowly scoped authenticated command observations without broadly trusting applications or changing credential enforcement.
- Move network-history decoding and process-signal derivation off the main thread.

## Detection resources

- Update the bundled YARA engine to 4.6.0 and the reviewed family rules to the December 6 curated snapshot: 85 rules in 12 files.
- Preserve existing review-only classifications; new binary signatures have format constraints to reduce generic text matches.
- Correct ESET detections caused solely by exact reviewed rule-source bytes. Rescan the remaining content; standalone, mixed and packed-payload detections remain covered. This is not a general source-archive exemption.
- Record hash-catalog review provenance. The reviewed macOS malware hashes are unchanged; no new public signed-feed generation is published by this release.

## Validation and limitations

- Source CI passed 1,271 tests, with four additional tests explicitly skipped and no failures; the YARA integration class passed all 28 tests in local Xcode.
- CI scanned 16,988 benign candidate files with no signature matches and 42 built executables with no matches.
- Installed private 5131 completed the exact ESET-source-only archive check without a new ESET alert. Earlier combined installed checks confirmed normal opening, Diagnostics and notification activation.
- Production 5132 excludes private diagnostic hooks. Signing, notarization, package and distribution receipts are recorded separately.
- Historical backup termination causality, natural WhatsApp updater behavior and SSH fallthrough remain unproven. This release does not claim to resolve all reports.
- Quarantine across different volumes remains unsupported: a failed quarantine leaves the file at its original location and reports the failure. The ESET source correction does not alter that behavior.
