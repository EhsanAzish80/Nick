# Nick Roadmap

## Version 5.2.1 — shipped December 20, 2026

Build 5164 corrects network attribution and Simple-mode wording. Numeric socket
addresses alone are informational; independent suspicious-network findings stay
actionable. Original incident evidence and review decisions are preserved. The
exact tested package shipped unchanged after focused local tests, a short
installed health assessment and user visual confirmation. See the
[release record](Releases/5.2.1-CHECKLIST.md).

The five deferred PRs (#229, #233, #234, #236 and #237) remain open and excluded.
No new soak, malware-effectiveness rating or full backup validation is claimed.
Later dependency and packaging changes on `main` are not part of this binary.

## Version 5.2.0 — shipped December 19, 2026

Build 5162 strengthens selected default-mode credential and ransomware protections,
reduces repeated attribution, encoding and write costs, and recovers retained
endpoint findings after transient ingestion failures. It includes Advanced File
Integrity review and corrected XProtect freshness checks. See the
[release record](Releases/5.2.0-CHECKLIST.md) for evidence and limits.

Five PRs remain deferred, now targeting `main` — #229, #233, #234, #236 and #237.
They cover download/execution evidence, cross-volume restore and verified copy,
downloader follow-on, and Keychain staging. Independent review, broader corpus
measurement and full backup-workload validation remain outstanding. No numeric
protection rating is established by this release.

The release integration branch was merged into `main` and removed. Historical
milestones and planning targets below retain their original scope and dates.

The roadmap favors verified protection, low false-positive rates, and modest
resource use over adding more labels or background monitors.

## Version 5.1.7 — shipped December 1, 2026

Build 5125 delivers scoped maintenance alerts, exact notification preferences,
menu-bar responsiveness, Email Guard review and readiness corrections,
recoverable quarantine, current-policy remediation checks, atomic signed hash
updates, accurate scan coverage and cleanup outcomes. The
[release notes](../Packaging/Release/v5.1.7/RELEASE_NOTES.md) describe the changes.

The remaining work includes final-package live-mail validation, the historical
intermittent UI and kernel-termination investigations, and full Backblaze and
Time Machine workload confirmation. Short captures establish their measured
window only. The [release record](Releases/5.1.7-CHECKLIST.md) separates these
items from completed checks.

## Version 4.0

Delivered in source and release packaging:

- Endpoint Security real-time file and process protection.
- Scam Guardian Network Extension content filter with signed-rule support,
  allowlists, emergency disable, and privacy-safe events.
- Email Guard attachment monitoring through the Endpoint Security extension.
- Guided setup based on verified component health.
- File-aware alerts with safe quarantine actions.
- Threat Timeline and corrected empty states.
- YARA 4.5.5 and confidence-aware enforcement.
- Native uninstaller and signed installer/disk-image pipeline.
- Background performance, event-volume, and cache bounds.
- Version 4.0.1 safety correction: Scam Guardian is observation-only and the
  Network Filter cannot drop ordinary traffic.

The clean-Mac checklist remains the release gate for every published build.

## Version 4.1: Runtime Compare and Network Diagnostics

Released in build 416:

- Local, read-only before-and-after snapshots for processes, persistence,
  listeners, outbound connections, system extensions, and sensor health.
- Restart-resumable same-Mac comparison with deterministic stable identities.
- Evidence classification, provider-health limitations, and bounded retention.
- Sanitized Markdown and JSON support-bundle preview and export.
- Cross-restart process-noise suppression and deterministic handling of
  overlapping active and retiring system-extension records.
- Explicit limits for observation duration, imports, snapshots, connections,
  exports, and stored comparisons.

Nick 4.1 does not enforce compliance, remediate MDM state, block network
traffic, integrate with an MDM server, or collect fleet data.

The accepted product, UI, schema, privacy, testing, and implementation record
is maintained in the
[Nick 4.1 Runtime Compare roadmap](archive/NICK_4_1_RUNTIME_COMPARE_ROADMAP.md).

## Versions 4.2-4.4: detection accuracy and operational clarity

Delivered:

- Stronger contextual evidence for developer tools, shell activity, signed
  updaters, encrypted application caches, and application-managed data.
- Safer quarantine, restore, and remediation behavior for missing or changed
  evidence.
- Consistent active-alert badges and green, orange, and red menu bar state.
- Persistent Deep Scan with canonical deduplication and strict boundaries
  between contextual behavior matches and concrete malware signatures.
- Live process signing and threat assessment instead of all-unknown columns.
- Network Activity explanations for app identity, destination type, ports,
  observation reason, and allow-action scope.
- Actionable Overview attention summaries that identify the root cause and
  route users to the relevant evidence.

## Version 4.6: Simple mode and security hardening

Delivered:

- Simple and Advanced modes, with Simple as the default for new installs.
- Streamed Deep Scan progress.
- 4.6.3: hardened communication between the app and the Endpoint Security
  extension, protected local event storage, a safer quarantine restore, and
  less sensitive process information in diagnostic logs.

4.6.3 is the final 4.x feature release.

## Version 5.0: trustworthy by design

Released 2026-10-16.

- Redesigned Simple mode with Home, Scan, Activity, Protection, and Storage.
- Shared protection and incident display states across the five status views.
- Root-owned incident and security-settings stores with authenticated changes.
- Durable Endpoint Security finding delivery with persistence acknowledgement
  and a readiness gate.
- Responsible-app attribution with bounded process chains for behavior
  findings.
- Validated identity-based exclusion when Nick scans its own signed bundle.
- Nick self-file tamper protection and safer, file-identity-bound remediation.
- Completed-download exact-hash checks for bounded supported locations.
- Verified Sparkle updates and visible update status.
- Local L1-L2 verdict learning for review-tier findings, off by default, with
  inspection, export, and reset controls.
- Network findings remain in Network Activity and do not create alerts or
  notifications in 5.0.

## Version 5.0.1

- Deliver eligible network findings into Activity with notifications.
- Harden extension self-protection and continuity reporting.
- Harden protected-evidence lifecycle and write-authorization policy.
- Expand shell-pipeline detection coverage while retaining command evidence.
- Persist retention counters across processes and relaunches.
- Review generic scan downgrades for signed software.
- Add a built-product rule gate and keep production policy material out of
  built test artifacts.

## Version 5.1: signed protection updates and detector reliability

Released 2026-11-02.

- Added verified, signed protection-intelligence updates with expiry,
  rollback protection, last-known-good recovery and offline use.
- Added an opt-in Strict Mode for eligible high-confidence rules. Strict Mode
  remains off by default, and unsigned community rules are never eligible for
  automatic enforcement.
- Expanded local detection and responsible-app attribution across credential,
  persistence, shell-pipeline, file-integrity and ransomware behavior.
- Hardened durable incident delivery, Endpoint Security response handling and
  extension-restart recovery.
- Reorganized Settings into clear General, Protection, Network, Privacy & Data,
  Exceptions, Logging and About sections, with technical controls gated in
  Simple mode, while preserving existing authorization flows.
- Added installed-build replay tooling so detection and prevention evidence can
  be measured separately.

Nick 5.1 makes no effectiveness-rating claim. The installed replay cleared the
release detection threshold, while broader prevention and remaining timing
measurements are tracked for 5.1.1.

## Version 5.1.1: prevention and timing validation

- Expand opt-in Strict Mode prevention for high-confidence credential theft,
  quarantine abuse, self-tampering and destructive file behavior, with a
  reviewed recovery path for legitimate software.
- Reduce app-side incident-ingestion delay so time-sensitive findings arrive
  inside their declared measurement windows.
- Verify detection timing and prevention separately with installed replay, and
  keep independent hash-corpus measurement as a separate effectiveness gate.
- Keep detection-only and prevented outcomes distinct. No 4/10 effectiveness
  claim will be made until the required evidence is measured on that build.

Build 5101 release validation: 995 Swift tests, 52 Python tests, signed/notarized
installer, and six installed synthetic prevention cases passed. Broader 5100
replay recorded 21/24 detections including every mandatory family; it is not
represented as a full 5101 run. Independent hash/behavior corpus results and ES
p99/deadline measurements remain open effectiveness work. No 4/10 rating is
claimed, and no additional soak is required for this patch release.

## Version 5.1.2: maintenance accuracy and recovery clarity

Release candidate 5103 adds scoped Chrome/GoogleUpdater, cloud maintenance,
installer, simulator and application-update fixes, clearer restart recovery,
and verified nested-executable provenance. The user reported successful focused
checks on a Mac Studio and M1 MacBook Pro. Final source validation: 1,003 Swift
tests; 52 Python tests passed earlier in the patch cycle. No new soak or scorecard
run was required. See the 5.1.2 release notes for measurement boundaries.

Our internal maturity scale runs from **1 (best) to 10 (lowest)**. The current
**4/10** milestone reflects substantial progress; the next 5.2 target is
**3/10**, with **1/10** a longer-term goal. These are planning assessments,
not measured malware-effectiveness ratings or independent certification.

## Historical 5.2 planning targets — not a shipped feature list

- Improve extension interruption diagnostics and collect bounded, explainable
  health evidence; verify response deadlines and event latency separately.
- Expand reproducible benign and malicious corpus evaluation and document
  false-positive and detection limits before making effectiveness claims.
- Pursue independent security review and broader multi-Mac validation.


- Refine TCC severity policy for Automation and protected user-folder grants,
  keeping meaningful permission changes actionable without reintroducing
  installer and system-maintenance noise. Classify shells, interpreters and
  Terminal only through validated SecStaticCode identity (`anchor apple`) and
  signing identifiers (for example `com.apple.Terminal`, `com.apple.osascript`
  and `com.apple.zsh`), never by executable name or path.
- Expand the L1-L2 learning shipped in 5.0 to additional eligible local review
  decisions while keeping the feature off by default.
- Learning never hides signature, hash or YARA detections, and never applies
  to unsigned code or script interpreters.
- A "What Nick learned" view in Settings showing each learned entry, why it
  exists and when it expires, with reset and export.
- On-device incident summaries and plain-language help drafting suppression
  rules, which you review and confirm.
- Everything stays on your Mac.

## Later: behavioral model

- Per-app behavioral baselines with explainable novelty scores.
- Train and evaluate the CoreML behavioral model on consented, de-identified
  signal data.
- Publish evaluation methodology, false-positive rate, and model limitations.
- Keep deterministic rules as an explainable fallback.
- Require model output to be supported by observable security evidence.
- No model output triggers kill, quarantine or block on its own.
- Provide local reset, export, and opt-out controls.

## Deferred unless a concrete requirement appears

- Packet-tunnel or full VPN operation.
- TLS interception or page-content inspection.
- Cloud upload of browsing history, mail content, or raw security events.
- Automatic deletion based solely on a heuristic or model score.
- A dedicated DNS proxy when the content filter already provides the required
  hostname enforcement.

## Version 5.1.3: emergency extension reliability

Build 5105 caches rename classification at ingestion and removes filesystem-aware URL construction from frequent file-open
checks, drains temporary objects per callback/work item, and batches unchanged
routine incident recurrences. New/actionable and protected evidence stays urgent.
Issue #122 supplied the Backblaze burst-load diagnostics; the exact workload is
not locally reproduced. See the 5.1.3 release notes for bounded test results and
remaining confirmation. This is a reliability patch, not a new effectiveness score.

## Version 5.1.4: reader-path and persistence follow-up

Build 5106 indexes exact shell-profile targets before ES starts, rejects special
files before header reads, separates notification retries from urgent incident
mutations and clarifies local deadline/response-error diagnostics. Matching 5105
crash reports identify the reader realpath call. Local tests do not establish
resolution of the reported later memory peak or every deadline failure; #122
remains open for workload confirmation.
