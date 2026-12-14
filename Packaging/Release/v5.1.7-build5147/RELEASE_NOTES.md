# Nick 5.1.7 (5147) — reliability corrections

This update addresses blocking volume-metadata work on the Endpoint Security reader, bounds queued mount handling across remounts, and avoids Foundation volume resolution for close-path size checks. It also fixes the reported Apple iCloud bird Python-staging rename false positive and makes credential-observation pressure warnings accurately distinguish dropped optional analysis from a protection restart.

The release includes the earlier repeated trust-validation, file-creation CPU, external-volume scan memory, credential-store ownership, window-opening/UI responsiveness and clang dependency-finalization corrections. Diagnostics include event-family counts, callback/AUTH timing distributions and deadline-kill reporting. Compressed incident reading is supported, but all writes stay plain for compatibility with older comparison builds. The Network Filter heartbeat changes from 10 to 15 seconds without changing its 30-second freshness window.

## Known limitations and validation

- A complete 24-hour soak was not obtained. The 5147 capture ended after about 65 minutes at the existing system-swap-growth safeguard; the project owner accepted this limited evidence and closed the soak requirement by exception. This is not a measured 24-hour pass.
- Focused USB, disk-image and slow-network/remount validation remains incomplete. The attempted network fixture stopped before mounting because of a harness error; that is neither an app failure nor a pass.
- 5147 recorded 1,425 missing Endpoint Security message deliveries in one 30-second burst. The missing event types and cause are not established. No deadline kill or AUTH response error was recorded during the captured 65-minute interval.
- Write costs remain a known limitation: 5146 measured roughly 420 MB/day across both extensions, extrapolated from a 4.5-hour sample. The shorter 5147 sample extrapolated to roughly 287 MB/day. These are not matched-workload or full-day comparisons, and the app process was not measured. One-third fewer heartbeat publications does not establish one-third less total I/O.
- The reporter's full Backblaze workload remains unproven. Classification-dependent external-volume scrutiny begins after asynchronous classification completes.
- Incident journaling, change-driven network health publication and later activation of compressed writes remain next-cycle work. The diagnostic budget now uses decimal 50 MB rather than 50 MiB; historical threshold flags are not directly equivalent.

The installer is signed, Apple-notarized and stapled. The project owner authorized publication of this exact tested package, accepting the stated validation limitations. Source and matching debug symbols are preserved.

Source CI passed 1,326 tests with four skipped and zero failures; both Sonar checks, Codecov, the benign YARA corpus and built-product gates passed. The packaged runtime source is `ac471d82775b81be85f1d66a8c7a44067952ad43`; integration commit `bd063716cf19ded819a57ccafe79e65d5453d69f` has an identical source tree. Release documentation commits do not change the binary.

Verified fixes covered by this release: #197 (Claude cookie ownership), #193 (clang dependency finalization), #139 (window opening) and #51 (main-thread work). #122, #129, #130 and #137 remain open with their respective evidence limits. Independent identity-service, release-record tooling and security-review work remain next-cycle drafts.
