# Nick 5.1.7 (5152) — clearer audits and File Integrity review

This update corrects misleading XProtect warnings, adds a dedicated Advanced File Integrity review tab, and corrects bounded matches against Nick's own reviewed YARA source.

## Fixed and changed

- Compare installed XProtect definitions with the version Apple offers. An old file date alone no longer means an update is missing. Unavailable checks remain unverified.
- Move File Integrity review out of System Audit and into Advanced mode. Explain each change, preview its current state and acknowledge only selected, recognized changes. Original evidence is retained, the selected file reference is updated, and future changes remain monitored. Acknowledgment is not a malware-free verdict.
- Reconsider exact reviewed YARA source representations within explicit size, time and work bounds. Independent signatures, contextual findings and genuine standalone or mixed payloads remain detectable; no archive or path whitelist is added.
- Preserve the scanned digest and source event ID in new remediation reports, including quarantine failures.

## Validation

The exact installer accepted on the Mac Studio is published unchanged. The app and both active extensions report 5152; XPC is connected, YARA is ready, AUTH response errors and locally observed late attempts are zero, and no matching deadline report was found among the available inspected reports. Advanced-only File Integrity retained the two unselected pending entries, and previously acknowledged fixture groups stayed cleared. No history or baseline reset was performed for this release check.

Local native validation: 1,341 passed, three skipped, zero failures. All 27 payload controls passed. Exact-head CI passed build/tests, both Sonar checks, coverage and the benign corpus gate. Packaged executables passed the raw product scan. All eight shipping binary/dSYM architecture UUID pairs match. Developer ID signatures, Apple notarization, staple and Gatekeeper checks passed.

Runtime source: `a1e3756e30694f61aaee9b000ae64d866bc04848`. Release documentation commits do not change the accepted binary. Installer SHA-256: `559a5067eeed950086d16f29f81d82d42a68bb16aafcf67f93ce0c9e65783701`. Apple submission: `fd90f676-3655-41dd-b5e7-e824d93b4c7e`.

## Known limits

- No new full-day resource measurement or full Backblaze backup validation is claimed. Build 5147's incomplete soak, incomplete mount coverage, unexplained event-loss burst and write-cost limitations remain open in its release notes. The earlier short 5147 capture extrapolated to about 287 MB/day across both extensions; this is not a 5152 full-day measurement and excludes the app.
- Cross-volume quarantine remains unsupported. Retrying the same cross-volume move cannot solve that limitation. Files remain at their original location after that failure.
- Legacy hashless quarantine-failure records cannot be conclusively reassessed from missing retained detector evidence. Recheck Detection and legacy recovery are deferred; historical records are not silently resolved or deleted.
- The new source correction is bounded and is not a statement that arbitrary source archives are safe.

macOS 26 or later; universal Apple silicon and Intel installer. The owner accepted this installed candidate and authorized publication. #219 and #221 are fixed by this release; #122, #129, #130 and #137 remain open. Drafts #203, #206, #210 and #211 remain next-cycle work.
