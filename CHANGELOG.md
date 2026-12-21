# Changelog

All notable user-facing changes to Nick are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Nick uses semantic versioning for public releases, with an independent
monotonically increasing macOS bundle build number.

## [Unreleased]

### Release engineering and dependencies

- Make the existing-key Security.framework/stdin Sparkle signing method the default for future packaging (#248), without credential-protection exceptions.
- Use reserved documentation addresses in network regression fixtures (#249), with unchanged scenarios and no broad scanning suppression.
- Update Sparkle to 2.11.0 (#251) and the SonarQube scan action to 9.0.0 (#250) on `main`. These later updates are not included in the existing 5164 package.

## [5.2.1] - 2026-12-20

Build 5164, published from the exact tested package without rebuilding it.

### Fixed

- Name recorded apps and destinations in network explanations and Simple mode, including retained socket observations.
- Treat a numeric socket endpoint alone as informational, with DNS use unknown. Preserve independent known-dangerous destination, phishing, reverse-shell and elevated findings.
- Keep original technical evidence, timestamps and review decisions unchanged when rendering clearer network text.

### Validation limits

- The Simple-mode correction passed 93 focused local tests. Installed 5164 health passed against the shipped freshness policy, and the user confirmed the names, destinations and wording.
- Preserve the original collector report. Its initial 30-second Endpoint Security limit was incorrect; saved samples were assessed against the shipped 75-second window without rerunning the check.
- This short installed snapshot is not a soak, effectiveness benchmark or full Backblaze validation. The five deferred PRs remain excluded.
- [Release notes](Packaging/Release/v5.2.1/RELEASE_NOTES.md) and [verification record](Documentation/Releases/5.2.1-CHECKLIST.md).

## [5.2.0] - 2026-12-19

Build 5162.

### Changed

- Apply scoped browser credential, SSH private-key and eligible login Keychain protection in default mode, preserving validated owner/helper and platform-reader allowances and the emergency stop.
- Enable the existing signed-policy ransomware rename burst block in default mode.
- Reduce repeated attribution work, incident snapshot encoding CPU and credential-event write amplification while preserving durable evidence.
- Expand the offline catalog to forty sourced indicators and clarify cross-volume quarantine-failure guidance.

### Fixed

- Reconcile retained endpoint threats after transient app-ingestion failures. Reviewed repeats retain their verdict and can reach the incident snapshot through the existing 15-minute batch.
- Recognize validated Apple installer SDK finalization and narrowly scoped iCloud bird stringsdata staging while retaining detection for untrusted lookalikes and encrypted replacements.

### Validation limits

- The fresh installed EICAR event was confirmed in the journal and incident snapshot after the documented batch. Eight other focused protection/control results are reused from 5160.
- No new full-day resource result, full Backblaze workload claim or numeric protection rating. Independent held-out exact-hash coverage remains 0/40, which does not measure YARA or behavioral effectiveness.
- Cross-volume quarantine/restore transactions, downloader follow-on correlation, the new download/chmod/launch detector and AUTH_COPYFILE-specific protection remain deferred.
- [Release notes](Packaging/Release/v5.2.0/RELEASE_NOTES.md) and [verification record](Documentation/Releases/5.2.0-CHECKLIST.md).

## [5.1.7 build 5152] - 2026-12-15

### Fixed

- Check the installed XProtect version against the version Apple offers, so an old file date alone does not create a stale-definitions alert.
- Recognize exact reviewed YARA source representations within bounded source archives while retaining independent signature matches and contextual findings.
- Preserve the scanned digest and source event ID in new remediation reports, including failed quarantine attempts.

### Changed

- Give File Integrity a dedicated Advanced-only review tab with explanations, exact selection, current-state previews and authorized acknowledgment of historical changes. Original evidence is preserved; unselected and future changes remain reviewable.

### Validation limits

- No new full-day resource measurement or full Backblaze backup validation is claimed. The resource and backup limitations documented with 5.1.7 build 5147 remain open.

## [5.1.7 build 5147] - 2026-12-14

- Move volume classification off the ES reader and bound mount generations.
- Correct validated helper ownership, clang output classification, iCloud staging and window/Diagnostics responsiveness.
- Preserve plain incident writes with compressed-read compatibility; reduce network heartbeat frequency.
- Add event-family, timing and deadline-kill diagnostics and accurate pressure/quarantine wording.
- CI: 1,326 tests, four skipped, zero failures. Soak accepted by owner exception; full-day writes, complete mount/backup coverage and the cause of one event-loss burst remain unproven.
- [Complete notes and limitations](Packaging/Release/v5.1.7-build5147/RELEASE_NOTES.md).

## [5.1.7 build 5132] - 2026-12-07

### Fixed

- Respect notification thresholds and update digest counts without duplicate or replayed alerts.
- Move network-history decoding and process-signal derivation off the main thread.
- Correct exact reviewed ESET rule-source self-matches while preserving mixed and packed-payload detection.

### Updated

- YARA 4.6.0 and 85 reviewed bundled rules; preserve prior review-only classifications.
- Hash-catalog provenance records the latest source review without inventing new hashes or publishing a new feed generation.

### Validation and limits

- Local Xcode YARA integration: 28 passed. Source CI: 1,271 passed, four skipped, zero failures; benign corpus and executable-product gates passed.
- Installed ESET-only source archive scan passed on private 5131. Production 5132 excludes private hooks.
- Historical backup/termination causality and cross-volume quarantine remain separate limitations.
- See [complete release notes](Packaging/Release/v5.1.7-build5132/RELEASE_NOTES.md).

## [5.1.7 build 5126] - 2026-12-02

### Fixed

- Explain unavailable Remote Login checks accurately and exclude unknown settings from fix prompts and failure segments. Confirmed enabled and disabled settings retain their correct actions.
- Verified after private 5126 installation, with all 1,241 local Xcode tests passing.

### Reviewed

- Code-scanning alert #62 concerns a reserved RFC 3849 documentation address in a normalization unit test. The alert was reviewed and resolved as a false positive, preserving the test coverage.

## [5.1.7] - 2026-12-01

### Fixed

- Reduce repeated activity rendering and focus the existing main window when opening Nick from the menu bar.
- Scope rename classifications to verified simulator caches, cloud staging, system assets and Gradle restore transactions; preserve unrelated ransomware checks.
- Match deployed canaries by exact path so backup copies do not trigger live-canary alerts.
- Correct a rule-source archive heuristic while retaining raw matches, unrelated signatures and mixed-payload detection.
- Add exact, time-limited notification preferences for eligible protected observations without changing enforcement or stored evidence.
- Compress bounded extension-health history losslessly to reduce routine writes, retaining legacy readers and restart recovery.
- Improve updater, notification-persistence and termination-report diagnostics.

- Restore Email Guard review findings for matching supported attachments; verify all five bundled mail rules before showing active coverage and report the 100 MiB real-time limit.
- Preserve and recover quarantine records after storage failures or interrupted commits; verify reviewed file content before quarantine and restore.
- Recheck current policy before automatic remediation and bind cached decisions to the current signed hash catalog.
- Apply signed hash generations atomically, allow retry after storage failure and withdraw replaced indicators while preserving independent sources.
- Preserve detector findings and show incomplete manual-scan coverage. Distinguish unavailable, empty and missing files in integrity and persistence reporting.
- Report actual storage cleanup outcomes and clearly label built-in network test observations.

### Validation and limits

- The final combined candidate passed 1,237 Xcode tests with zero failures or skips. All 50 scorecard-reader tests passed.
- Installed checks confirmed normal menu-bar opening, active protection and no new WhatsApp cookie denial during reopening.
- Historical intermittent GUI stalls, kernel terminations and full Backblaze/Time Machine workload resolution remain under investigation. Short captures do not establish a whole-day write budget.

## [5.1.6] - 2026-11-22

### Fixed

- Coalesce credential observations before expensive identity validation to stop repeated trust work.
- Replace repeated creation-history pruning/sorting with bounded heap/path-index tracking while preserving atomic-save behavior.
- Release temporary read allocations per streaming-hash chunk to keep long scans bounded.
- Keep deferred AUTH response ownership at submission and run watchdogs independently of worker work, with bounded same-verdict recovery for an internal response communication failure.

### Diagnostics and validation

- Add bounded pending-AUTH, scan, mount, slow-response and callback diagnostics; private synthetic delay hooks stay disabled in the public build.
- 1,091 local Xcode tests passed. Fresh PR CI, both Sonar checks and Codecov patch passed on the merged source.
- Installed private 5118 completed the retained SMB fixture (552 files in 277 seconds) below 101 MiB sampled footprint, with no new termination reports or response errors. Both synthetic worker-delay watchdog checks passed.
- These focused results do not establish the cause of historical kernel terminations or full reporter-workload resolution; issue #122 remains open. Existing protection/trust decisions are unchanged.

## [5.1.5] - 2026-11-18

### Fixed

- Journal endpoint acknowledgements instead of rewriting full snapshots, and skip absent or repeated IDs.
- Enforce journal checkpoints using the actual writer offset rather than cached file-size metadata.
- Journal network observations, preserve restart recovery and bounded retention, and batch unchanged network incidents without delaying enforcement.
- Bound the network telemetry throttle during unique-host churn.

### Validation

- 1,029 Xcode tests passed; two installed 5107 workload runs completed 196,608 synthetic file reads without observed extension restarts or new actionable alerts.
- The original multi-hour Backblaze workload remains unverified; issue #122 stays open.

## [5.1.4] - 2026-11-17

### Fixed

- Replace reader-thread shell-profile realpath checks with a precomputed exact-path index.
- Reject special files and symlinks before worker header classification.
- Separate incident persistence urgency from notification retries and unchanged observations, retaining urgent enforcement and durable acknowledgements.
- Clarify local deadline observations, response errors, process restarts and latency sampling limits.

## [5.1.3] - 2026-11-16

### Fixed

- Cache rename classification once per event instead of repeating filesystem-aware work across a busy window under the behavior-tracker lock.
- Remove filesystem-aware path construction from high-frequency Endpoint Security authorization checks.
- Bound callback and deferred-work temporary-object lifetime with autorelease pools.
- Batch routine incident recurrences while preserving immediate durable handling of new and actionable security evidence.
- Address reliability issues identified in Backblaze burst-load report #122 without excluding backup apps. Exact workload confirmation remains pending.

## [5.1.2] - 2026-11-13

### Fixed

- Recognize validated Chrome profile ownership, scoped GoogleUpdater quarantine removal, and nested Loom executable provenance.
- Present expected restart recovery as informational and preserve runtime-gap observation times.
- Scope cloud, installer, GeoServices, simulator and WhatsApp updater rename maintenance by identity and paired paths.
- Preserve verified Git public-key derivation context and identify the affected client in permission-change events.

## [5.1.1] - 2026-11-07

### Fixed

- Scope routine maintenance/updater findings using validated identity and paths.
- Preserve Git signing context and prevent Nick scanner self-blocking.
- Reject special files before extension prefix reads to avoid stalled reporting.
- Persist new findings and actionable recurrences promptly, including scanner findings without raw tier metadata.
- Record successful AUTH denials accurately for Strict Mode credential, tamper and ransomware protection.
- Correct menu-bar activation, alert review, rename wording and history confirmation.
- Improve validated nested-code scanning and first-run/privacy documentation.


## [5.1.0] - 2026-11-02

### Added

- Signed threat-intelligence bundle updates with signature, expiry, rollback,
  last-known-good and user-visible update status.
- Opt-in Strict Mode and an emergency stop that preserve detection while
  allowing the user to control supported prevention.
- Credential-store, download-to-interpreter, hidden-password-prompt,
  persistence, transient file-deletion and ransomware-behavior evidence.
- Installed ATT&CK replay tooling with build matching and durable evidence
  provenance; no effectiveness rating is claimed from that internal evidence.
- Harmless signed file and web canaries for validating the update path without
  using live malware or hostile destinations.

### Changed

- Settings now uses separate General, Protection, Network, Privacy & Data,
  Exceptions, Logging and About tabs, with a gated technical view in Simple
  mode and search in Advanced mode.
- Activity uses stable rule identifiers, behavior-first titles, last-seen
  ordering and visible occurrence counts.
- Endpoint findings are journaled and incident/settings writes are coalesced to
  reduce steady-state disk writes while retaining persistence acknowledgements.
- Routine Apple maintenance, installer, sync and atomic-replacement activity is
  classified more precisely without name- or path-only trust.

### Fixed

- Endpoint Security callback paths avoid blocking process inspection and XPC
  reply continuations complete exactly once across reconnects.
- Protection continuity distinguishes sanctioned updates, ordinary restarts and
  unexpected gaps.
- Browser-store ownership, keychain-transfer verification, launch-item grouping,
  scan self-approval and responsible-app attribution no longer create the
  previously observed duplicate or self-generated findings.
- Network calls no longer wait for diagnostic event-file rewrites.

### Known limitations

- Strict Mode remains off by default. The release does not claim the roadmap's
  4/10 effectiveness target; broader prevention and detection-latency work are
  planned for 5.1.1.
- Independent known-family corpus coverage and behavior-only effectiveness are
  not measured for this release.

## [5.0.0] - 2026-10-16

### Added

- A redesigned Simple mode for Home, Activity, Protection,
  scanning, and Storage, while retaining the full diagnostic and monitoring
  tools in Advanced mode.
- One protection-status presentation used by Home, Activity, Overview, Smart
  Scan, and System Audit so the same incident set has the same status and count.
- Responsible-app attribution for behavior detections, including bounded
  helper, command-line tool, and shell chains.
- Local review learning with explicit controls to inspect, export, and reset
  learned decisions.
- A small, versioned offline exact-hash catalog with provenance displayed in
  Diagnostics and acknowledgements in Settings.
- Password-approved security settings and reviewed actions backed by protected
  root-owned incident and settings stores.
- Nick self-file tamper protection and completed-download exact-hash checks in
  Downloads, Desktop, and Mail Downloads for files up to 100 MiB.
- Durable alert delivery that reopens dismissed protected incidents when new
  matching evidence arrives.
- Verified in-app updates through the signed Sparkle feed.

### Changed

- Incident rows and details now share one status: Needs review, Blocked,
  Quarantined, Remediation needed, Resolved, or informational Observed.
- Behavior incidents use command-specific explanations and actions; file
  quarantine is offered only when there is an actionable file-content finding.
- Download-to-shell detection requires retained command evidence and displays
  the redacted command that matched.
- Ransomware rename detection distinguishes normal atomic text replacement
  from destructive renames and high-entropy replacement behavior.
- Clearing alert history preserves settings, suppression rules, dismissal
  records, trusted processes, cooldowns, and learned decisions.
- Storage is available in both interface modes and links to JunkYard Cleaner
  for deeper storage analysis and cleanup.

### Fixed

- Live process ancestry is reconciled for any app, helper, CLI, and shell chain,
  including processes that started before Nick's extension.
- Scanning Nick's own app now relies on strict validated Developer ID identity,
  while a damaged or impersonating bundle is scanned normally.
- Failed remediation remains visible and actionable with an accurate reason.
- CMake-style atomic replacements no longer produce ransomware findings, while
  destructive write-then-swap behavior remains detectable.
- System Audit now treats a custom System Integrity Protection configuration
  as partially disabled instead of potentially reporting SIP as fully enabled.

### Upgrading from 4.x

- Nick performs a one-time migration of supported local settings and incident
  history.
- macOS may request password or Touch ID approval for protected settings and
  security-sensitive actions.

### Known limitations

- Network findings appear in Network Activity only; they do not create alerts
  or notifications and traffic is not blocked.
- Completed-download exact-hash checks do not cover custom download folders.
- MDM management and compliance enforcement are not supported.
- An independent security review is pending.

## [4.6.3] - 2026-10-05

### Changed

- Hardened internal communication with the Endpoint Security extension and
  protected locally persisted security events.
- Hardened quarantine restore while retaining original file ownership and
  permissions for newly quarantined files.
- Removed an unused privileged scan interface; manual and Deep Scan continue
  to run locally in the app.
- Reduced sensitive process information written to diagnostic logs.
- Reworked the welcome screen around four user outcomes and clearer Simple and
  Advanced mode language.
- Refined the README positioning, first-run path, current release details and
  false-positive reporting guidance.

## [4.6.2] - 2026-09-27

### Added

- Simple mode, the new default: a friendly Home with one status card
  (protected, needs attention, or threat stopped), four plain protection cards,
  a Mac security settings bar with one-click fix, and "What Nick did lately".
  The sidebar has four destinations — Home, Scan, Activity, Protection — plus
  Settings.
- Simple Scan: Quick Check, Full Scan and "Check a File or Drive", with a
  plain verdict and Show in Finder / Move to Trash for anything flagged.
- Simple alert sheet: what happened, what Nick did and what to do, with
  "I trust this app", Keep in Quarantine and Move to Trash. Rule names,
  scores and paths sit behind Technical details.
- Simple Activity: alerts, Quarantine and blocked launches on one timeline,
  grouped by day, with All · Needs action · Blocked · Quarantined filters.
  Quarantined files can be kept, restored or deleted from there.
- Simple Protection: the four protection groups with a one-line explanation,
  a Websites & Email switch, Fix rows for anything paused, and each Mac
  security setting in plain words with a button to fix it.
- Advanced mode keeps every section. Switch with the Simple | Advanced control
  in the toolbar, View ▸ Advanced Mode (⇧⌘A), or Settings ▸ General ▸ Show
  advanced tools. Switching keeps you on the equivalent page.

### Changed

- New colour system with one green accent and status colours that meet 4.5:1
  contrast in light and dark mode.
- "Simple alerts" is now part of Simple mode. If you had turned simple alerts
  off, Nick starts in Advanced mode.
- In Simple mode, Settings hides logging and integrations, monitored folders,
  trusted processes and alert rules behind "Show advanced settings".
- In Simple mode the "notifications are off" warning appears as a row on
  Activity and Protection instead of a strip across the window.
- Welcome and setup screens explain Simple and Advanced views.
- Simple Home has subtle motion: the hero crossfades between states, the
  protected ring breathes slowly while the window is in front, Run Quick
  Check runs in place with a progress ring, new activity slides in, and
  protection cards react to hover and status changes. All of it is off with
  Reduce Motion, and nothing animates while the window isn't visible.
- Advanced Overview: neutral feature tiles with On / Off / Paused chips (the
  Smart Scan tile is gone; it duplicated the header button), a compact
  "Recent activity" card instead of the full-height table, an amber attention
  card with a Review button, and Smart Scan / Scan a File… in the toolbar.
- Fixed the Overview headline grammar ("1 issue needs attention").
- New Scan menu with Run Full Scan (⌘R) in both modes; it replaces the
  toolbar Run Scan button.

### Fixed

- Clicking the menu bar icon now shows Nick's window in front in one click,
  and clicking it again hides it. Before, it could just add Nick to the Dock
  and need a second click there, because the window lookup relied on the
  window title, which changes with the current page.
- Deep Scan no longer sits on "Indexing files…" for minutes: files are scanned
  while locations are still being walked, and progress shows how many files
  were found and checked so far.

## [4.6.1] - 2026-09-26

### Fixed

- Deep Scan immediately shows an indexing indicator and continues publishing
  progress while busy scan workers complete, so the interface no longer appears
  frozen before results arrive.
- Manual update checks now show whether Nick is checking, current, has an update
  available, or encountered an error.
- Settings now displays the app's actual release version instead of a hardcoded
  development label.

## [4.6] - 2026-09-26

### Added

- Family signatures for macOS malware and cross-platform implants (Lazarus/RustBucket, 3CX, LockBit for macOS, CloudMensis, KeyDnap, EvilQuest, Gimmick, and others) from vetted, redistributable sources, with rule authors credited in every finding.
- Behaviour rules for Atomic/AMOS-style stealers: fake password prompts verified with `dscl`, and wallet/browser/Keychain/Notes harvesting.
- Rename-based ransomware detection: bursts of files renamed to a new, uncommon extension, and deletion or renaming of a canary.
- Known-malware hashes are checked before an unknown binary's first launch, so a known sample is blocked on its first run.
- A benign-corpus false-positive gate and rule lint in CI.

### Changed

- Real-time scanning trusts only platform binaries and Apple-issued Team ID signatures. Ad-hoc signed code, and anything run from staging or persistence locations, is content-scanned when it launches.
- One shared verdict policy for Deep Scan, the Downloads watcher, and real-time scanning. Rule semantics (`class`, `severity`) come from rule metadata.
- Deep Scan runs on several cores, covers hidden files and more staging locations (`/Users/Shared`, `~/.local`, `~/.config`, Application Scripts), and skips opaque caches by file content instead of scanning every extensionless file.
- USB and disk-image scans only hash and scan content that can run, including hidden files.
- Ransomware canaries look like documents (hidden from Finder) so ransomware that skips dot-files still touches them.
- Email Guard reports a risky attachment type as an observation; only scan evidence makes it a threat. Thunderbird, Spark, Mimestream, and Airmail are covered.

### Fixed

- A file rewritten after a clean scan could keep its clean verdict for up to five minutes.
- A `.git` or `Package.swift` next to a payload, or a dotfiles repository in the home folder, could downgrade findings to "development artifact".
- After the first YARA or persistence alert, further alerts from the same rule for other files were withheld until the next full scan.
- Browser downloads (renamed on completion) were never scanned by the Downloads watcher.
- A self-signed certificate claiming a Team ID was treated as a trusted signature; the network filter trusted signing identifiers that any ad-hoc binary can claim.
- An invalid rule file silently disabled every rule file after it.
- Noisy rules: the Electron/JIT entitlement, a two-integer byte pattern, OpenSSL strings, and documentation text no longer produce findings.
- SQLite text parameters could reference freed memory in the signature and quarantine databases.

### Performance

- YARA scans no longer serialise behind one lock; files are read once for hashing and scanning; libyara fast mode is enabled.
- Removed an exec-path predictor whose result was discarded, a full code-signature validation whose result was unused, and per-render file reads in Overview.

### Verification

- 443 automated tests executed: 439 passed, 4 platform-dependent tests were skipped, and 0 failed.
- The optimized app, Endpoint Security extension, Network Filter extension, helper, and uninstaller build successfully; all embedded shipping bundles report version 4.6, build 427.
- All 80 bundled YARA rules compile and pass metadata validation. A benign corpus of 7,540 executable candidates produced no malware-family/signature matches.

## [4.5] - 2026-08-24

### Changed

- Deep Scan recognizes verified SwiftPM artifact caches, XCFramework slices, scratch products, and other structured development outputs without hiding raw evidence.
- Overview and Smart Scan now use the same fresh, version-matched Endpoint Security heartbeat for protection status.
- Download-to-shell detection requires explicit shell execution evidence.

### Fixed

- Apple platform binaries without conventional Team IDs are no longer misclassified as ad-hoc when they satisfy Apple's signature anchor.
- Email attachment heuristics no longer become active findings for incompatible file formats.
- Signed shell interpreters cannot automatically legitimize attacker-controlled LaunchAgent arguments.
- Attention descriptions now interpolate the actual issue counts.

### Verification

- 424 automated tests executed: 420 passed, 4 platform-dependent tests were skipped, and 0 failed.
- The app, Endpoint Security extension, Network Filter extension, and uninstaller all report version 4.5, build 426.
- An installed deep scan examined 96,555 files with no concrete threat verdicts and two remaining review findings for locally installed Zoom updater LaunchAgents.
- The signed package and disk image are Developer ID signed, notarized, stapled, and accepted by Gatekeeper.

## [4.4] - 2026-08-23

### Added

- Network Activity now explains the responsible app, destination type, port context, observation reason, and the scope of each allow action.
- Overview identifies the specific protection or scan result that needs attention and provides a direct route to review it.

### Changed

- Deep Scan now separates concrete malware signatures from contextual behavior matches, uses rule metadata for severity, and presents total matches separately from findings that need review.
- Process signing and threat columns resolve live evidence instead of leaving every process as unknown; pending and unavailable evidence are labeled explicitly.
- Alert context and remediation wording now distinguish observations, historical evidence, missing files, and actionable threats.

### Fixed

- Deep Scan continues when the user changes sections, prevents overlapping starts, cooperates with cancellation, and avoids mutating results after cancellation.
- Reduced false positives from application caches, developer repositories, Homebrew wrappers, canonical path aliases, and broad behavior rules without suppressing concrete or critical signatures.
- Canonical rule/path deduplication prevents duplicate findings for aliases such as `/tmp` and `/private/tmp`.
- Ignored paths and trusted contexts can suppress only non-critical behavioral findings; malware signatures and critical evidence remain visible.

### Verification

- 406 automated tests executed: 402 passed, 4 platform-dependent tests were skipped, and 0 failed.
- The app, Endpoint Security extension, Network Filter extension, and uninstaller all report version 4.4, build 422.
- The signed package and disk image are Developer ID signed, notarized, stapled, and accepted by Gatekeeper.

## [4.3] - 2026-08-23

### Changed

- The menu bar shield is rendered as an explicit green, orange, or red image so macOS cannot replace its attention state with a black template icon.
- Active-alert badges and menu bar state now use the same actionable, user-facing evidence as the Alerts view.
- Sparkle performs daily automatic update checks while leaving installation under user control.

### Fixed

- Resolved or reclassified alerts no longer leave a stale badge when the Active list is empty.
- Alerts for disappeared files and ended processes remain historical evidence without being counted as current threats.
- Check for Updates now invokes Sparkle directly and records update discovery and completion results for diagnosis.

### Verification

- 373 automated tests executed: 369 passed, 4 platform-dependent tests were skipped, and 0 failed.
- The app, Endpoint Security extension, Network Filter extension, and uninstaller all report version 4.3, build 421.
- The signed package and disk image are notarized, stapled, and accepted by Gatekeeper.

## [4.2] - 2026-08-23

### Added

- Alert explanations now identify the originating parent application when that evidence is available, including clearer context for shells, build tools, SSH, Git, curl, and other dual-use developer commands.
- The menu bar icon now reflects protection state with green, orange, and red attention levels.

### Changed

- Signed software in installed locations is described as a rule match that needs review rather than a confirmed malware identity.
- Reverse-shell and living-off-the-land detections now require stronger command, parent, signing, path, or network context before escalating.
- Ransomware detection recognizes application-managed encrypted cache traffic and requires corroborating behavior before quarantine.
- Persistence results distinguish a missing executable from an unsigned or malicious executable.

### Fixed

- Prevented common developer workflows and signed updaters from repeatedly producing high-confidence malware wording without supporting evidence.
- Prevented WhatsApp encrypted media-cache writes from being quarantined solely because the files have high entropy.
- Quarantine now validates evidence hashes, preserves duplicate samples with unique vault records, and never deletes the original when isolation fails.
- Restore and remediation paths now fail safely when a file has disappeared or no longer matches the recorded evidence.

### Verification

- 373 automated tests executed: 369 passed, 4 platform-dependent tests were skipped, and 0 failed.
- The app, Endpoint Security extension, Network Filter extension, and uninstaller all report version 4.2, build 420.
- The signed package and disk image are notarized, stapled, and accepted by Gatekeeper.

## [4.1] - 2026-08-12

### Added

- Runtime Compare captures local before-and-after snapshots of processes,
  persistence, listening ports, connections, system extensions, and sensor
  health.
- Deterministic comparison explains observed changes, evidence quality, and
  visibility limitations without presenting the result as compliance proof.
- Sanitized Markdown and JSON support bundles can be previewed and exported
  without modifying the locally stored comparison.
- Interrupted comparisons can be resumed after a restart on the same Mac.

### Changed

- Runtime snapshots and imports now have explicit event, record, file-size,
  retention, and observation-time limits.
- Cross-restart comparison ignores short-lived process churn and prefers the
  active system-extension generation when macOS reports overlapping records.
- Provider health is part of comparison accuracy: unavailable evidence creates
  a visibility warning instead of unsupported added or removed findings.
- Process enumeration retries the macOS process-table sizing race rather than
  treating a transient `ENOMEM` result as an empty inventory.

### Fixed

- Prevented duplicate process and extension identities from crashing a
  follow-up comparison.
- Prevented hundreds of misleading process-removal findings after restart.
- Prevented retiring system-extension records from creating false Nick
  extension state changes.

### Verification

- 349 automated tests executed: 345 passed, 4 platform-dependent tests were
  skipped, and 0 failed.
- A real baseline, restart, and follow-up comparison reduced the prior 496
  noisy findings to 40 evidence-backed observations with no process flood or
  false Nick extension transitions.
- The signed package and disk image are notarized, stapled, and accepted by
  Gatekeeper.

## [4.0.1] - 2026-07-30

### Changed

- Scam Guardian is now observation-only and cannot interrupt ordinary network
  traffic.
- Network policy configuration is versioned; missing, stale, or invalid
  configuration fails open.
- Scam Guardian status and documentation now distinguish destination
  monitoring from active blocking.
- Endpoint Security and Network Extension setup continues to require current
  runtime health before protection is shown as ready.

### Fixed

- Prevented the Network Filter from disrupting browsers, Git, developer tools,
  AirDrop, Handoff, and other legitimate connections.
- Corrected network observations so known-rule matches remain visible for
  review without being converted into drop verdicts.

### Verification

- All 321 automated tests passed; 4 platform-dependent tests were skipped.
- The signed package and disk image were notarized, stapled, and accepted by
  Gatekeeper.

## [4.0] - 2026-07-27

### Added

- Endpoint Security system extension with authenticated XPC health reporting.
- Network Extension content filter for Scam Guardian.
- Email attachment screening for supported Apple Mail and Outlook locations.
- Guided protection setup and native uninstaller.
- Threat Timeline, ransomware sentinels, file-integrity monitoring, and
  privacy-permission monitoring.
- Signed package, disk-image, notarization, and Sparkle release tooling.

### Changed

- Alerts now explain detected files, rule matches, source context, recommended
  action, and available remediation.
- Smart Scan reports verified runtime health instead of assuming installed
  components are active.
- Background monitoring, caches, persistence, and UI refresh work are bounded
  to reduce system impact.
- Continuous integration now builds every shipping component, runs tests with
  coverage, and reports to Codecov and SonarCloud.

### Security

- Network enforcement is allowlist-first and fails open if configuration cannot
  be read.
- Downloaded network rules require an Ed25519-signed envelope. Publication
  remains disabled until the production signing key is embedded and verified.
- Obsolete Python pickle-loading tools were removed.

## [3.0] - 2026-06-02

### Added

- YARA-based malware scanning.
- Endpoint Security integration groundwork.
- Expanded system-health and security reporting.

See the [Nick 3.0 release](https://github.com/EhsanAzish80/Nick/releases/tag/V3.0).

## [1.2] - 2026-05-25

### Added

- Behavioral scoring and reporting improvements.

See the [Nick 1.2 release](https://github.com/EhsanAzish80/Nick/releases/tag/v1.2).

## [1.1] - 2026-05-25

### Changed

- Detection hardening and interface improvements.

See the [Nick 1.1 release](https://github.com/EhsanAzish80/Nick/releases/tag/v1.1).

## [1.0] - 2026-05-24

- Initial public release.

[Unreleased]: https://github.com/EhsanAzish80/Nick/compare/v5.2.1...HEAD
[5.2.1]: https://github.com/EhsanAzish80/Nick/releases/tag/v5.2.1
[5.2.0]: https://github.com/EhsanAzish80/Nick/releases/tag/v5.2.0
[5.1.1]: https://github.com/EhsanAzish80/Nick/compare/v5.1.0...v5.1.1
[5.1.0]: https://github.com/EhsanAzish80/Nick/compare/v5.0.0...v5.1.0
[5.0.0]: https://github.com/EhsanAzish80/Nick/compare/v4.6.3...v5.0.0
[4.6.3]: https://github.com/EhsanAzish80/Nick/compare/v4.6.2...v4.6.3
[4.6.2]: https://github.com/EhsanAzish80/Nick/releases/tag/v4.6.2
[4.6.1]: https://github.com/EhsanAzish80/Nick/releases/tag/v4.6.1
[4.6]: https://github.com/EhsanAzish80/Nick/releases/tag/v4.6.0
[4.5]: https://github.com/EhsanAzish80/Nick/releases/tag/v4.5.0
[4.4]: https://github.com/EhsanAzish80/Nick/releases/tag/v4.4.0
[4.3]: https://github.com/EhsanAzish80/Nick/releases/tag/v4.3.0
[4.2]: https://github.com/EhsanAzish80/Nick/releases/tag/v4.2.0
[4.1]: https://github.com/EhsanAzish80/Nick/releases/tag/v4.1.0
[4.0.1]: https://github.com/EhsanAzish80/Nick/releases/tag/v4.0.1
[4.0]: https://github.com/EhsanAzish80/Nick/releases/tag/v4.0.0
[3.0]: https://github.com/EhsanAzish80/Nick/releases/tag/V3.0
[1.2]: https://github.com/EhsanAzish80/Nick/releases/tag/v1.2
[1.1]: https://github.com/EhsanAzish80/Nick/releases/tag/v1.1
[1.0]: https://github.com/EhsanAzish80/Nick/releases/tag/v1.0
