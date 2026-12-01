# Nick Architecture

This document describes the architecture implemented in Nick 5.1.7 (build 5125). It is for
contributors and reviewers who want to understand the product's current
boundaries. Planned and inactive components are identified explicitly.

## Product boundary

Nick is a local macOS security and diagnostic application. The current release
contains a user-session app and two system extensions:

```text
Nick.app
├── SecurityEngine and MonitorCoordinator
├── process, persistence, connection, capture, and system-audit monitors
├── Deep Scan, Runtime Compare, quarantine UI, reports, and setup
├── ExtensionXPCClient
└── NetworkProtectionManager

NickExtension.systemextension
├── EndpointSecurityClient and authorization handlers
├── FileScanner, SHA-256 cache, and vendored libyara 4.5.5
├── email attachment and external-volume scanning
├── ransomware, file-integrity, and privacy monitoring
├── quarantine
└── authenticated XPCServer

NickNetFilter.systemextension
├── NEFilterDataProvider
├── NetworkProtectionPolicy and ScamGuardian
├── signed-envelope validation infrastructure
└── bounded health and observation-event persistence
```

Installation is not treated as proof that protection is running. The app uses
fresh health records and live XPC status before presenting a component as
active.

## Active data flows

Nick currently has four related but separate detection paths. They do not all
feed one central correlator.

### Endpoint Security

`NickExtension` subscribes to Endpoint Security authorization and notification
events. Authorization handlers perform bounded cache and exact-hash checks,
respond within the operating-system deadline, and move longer work off the ES
callback queue. Modified files can be scanned with YARA, evaluated for file
integrity, email attachment, and ransomware evidence, and reported to the app
over XPC.

The extension may deny a file operation when an exact curated hash is already
known or the user has explicitly promoted a reviewed finding to blockable.
Novel YARA findings are normally produced after the authorization response and
are presented for review rather than silently blocked.

Catalog lookups and cache entries carry the committed catalog revision. A scan
that finishes after a catalog replacement cannot insert an obsolete positive
or negative decision. Authorization consumes the revision from memory.
Automatic remediation rechecks the current rule approval and blocking policy
at the action boundary.

Email Guard scans supported local attachment formats with a 100 MiB per-file
budget. All five rules in its expected bundled rule file must load before the
app reports active screening. Matching mail heuristics use review severity and
retain their provenance through incident persistence.

### App monitoring and correlation

`SecurityEngine` runs local system-audit, persistence, process, connection, and
capture-device monitors. `MonitorCoordinator` performs lightweight process
checks every five seconds and schedules the more expensive full sweep no more
often than every five minutes.

These monitors emit `ThreatSignal` values. `ThreatCorrelator` retains a bounded
30-second window and applies deterministic `CorrelationRule` instances. Trusted
processes, suppression rules, stable incident identities, and temporary
acknowledgements reduce repeated or low-confidence alerts.

`SecurityEngine` owns one correlator and presents the extension's root-owned
incident store. App monitors,
Deep Scan, FSEvents, detector-confirmed Endpoint Security findings, privacy and
integrity findings, and USB findings enter that incident boundary.
Authenticated changes protect security settings and user-reviewed incident
actions. The source detector still decides what its raw observation means; the
incident store applies suppression, deduplication, lifecycle, local
explanation and notification policy once. File-oriented bursts are coalesced
by rule and actor identity, each rule has a bounded share of the 100 retained
incident slots, and Diagnostics reports how many incidents retention evicted.
Endpoint findings use durable delivery with acknowledgement only after
persistence; the app waits for incident-store readiness before presenting the
current protection state.

`ProtectionStatus` and `IncidentDisplayStatus` provide the shared status and
actionable count used by Simple Home, Activity, Advanced Overview, Smart Scan,
and System Audit. Behavior incidents carry a validated responsible-app identity
and a bounded process chain for presentation; attribution does not change the
incident's severity or enforcement policy.

The Endpoint Security extension denies deletion or replacement of Nick's
protected installation paths unless the actor has one of the exact validated
Nick/Sparkle or Apple-installer signing identities. Nick/Sparkle actors are
resolved from the Endpoint Security audit token and checked dynamically against
an Apple-anchored Team ID plus identifier requirement; results are cached by
cdhash. Rename authorization checks both source and destination, and untrusted
opens, truncates, creates, links and clones into the app bundle are denied. The bundled uninstaller is the complete removal
path; Finder's narrow move of `/Applications/Nick.app` into the user's Trash is
also allowed only for the console user's real Trash or a mounted volume's
`.Trashes/<uid>` directory. It creates a visible informational notice but does
not remove Nick's generated data or system components.
Validated update/reinstall activity is collapsed into one informational
maintenance incident instead of a protected-path alert burst.

### YARA and Deep Scan

`YARAEngine` wraps vendored libyara 4.5.5. Rule files are validated separately,
compiled into immutable rule sets, and scanned with bounded concurrency and a
10-second per-file timeout.

`DeepScanner` streams candidate discovery and scanning concurrently and stops
at a bounded total time budget, reporting candidates skipped by that budget.
Match classification considers rule class and severity, file format, verified
development layouts or repositories explicitly selected by the user, Homebrew
receipts, signed application context, and code signing state. A Nick application
bundle is excluded only after strict
Security.framework validation of its Developer ID identity and nested code; an
unvalidated or modified bundle is scanned normally. Concrete family signatures
remain actionable regardless of path; broad behavior matches can remain visible
without becoming alerts.

An FSEvents watcher provides additional post-write YARA coverage for newly
created or modified executable content in selected directories. Its bounded,
coalescing queue counts overload drops rather than silently discarding them.
This is post-launch evidence; only the curated exact-hash lookup participates
in the measured pre-launch authorization budget.

### Network observation

`NickNetFilter` receives socket-flow metadata from Network Extension. It can
evaluate hostname or IP, remote port, source application identity, bundled
lookalike-domain logic, and any locally installed valid signed rule envelope.
It does not inspect payloads, page contents, URL paths, query strings, or form
data.

The shipping provider is observation-only and returns an allow verdict for all
flows. Missing, stale, or invalid configuration also fails open. Network
observations are stored locally in a bounded app-group record. Eligible
findings enter the durable incident pipeline. Reserved built-in test
observations keep their test identity; independent signed matches retain
their own classification.

## Alert and response flow

```text
local monitor and extension findings
        │
        ▼
deterministic correlation rules
        │
        ▼
ThreatAlert ──► on-device Apple Foundation Models explanation
        │                     (text only)
        ├──► optional local verdict learning (review tier only; visible)
        ├──► app UI and local notification
        ├──► optional local file/stdout output
        └──► optional user-configured webhook

Endpoint Security findings ──► protected journal ──► authenticated XPC ──► root-owned incident store
Network Extension findings  ──► local observation store ──► Network Activity
Camera/microphone transitions ──► CoreMediaIO/CoreAudio callbacks ──► incident store
```

Apple Foundation Models runs only after deterministic code has created an
alert. Generated text cannot alter severity, scoring, Endpoint Security
authorization, quarantine, process termination, or network policy. If model
generation is unavailable, Nick uses a deterministic template.

Verdict learning is a separate deterministic, local feature and is off by
default. Enabling it is stored in the root-owned settings store and requires
user-presence authorization. After authenticated Dismiss or Always Allow
verdicts on two different incidents, Nick may activate an expiring key made
from the Security.framework-validated signing identity, rule ID, and bounded
context. Until then the entry is visibly pending. A later exact match in the
explicitly reviewable tier is lowered to informational priority but remains
visible. Protected, hash, signature, YARA,
persistence, high-risk-path, unsigned, ad-hoc, interpreter, and command-tool
evidence cannot create or use learned entries. The entries live with incidents
in the root-owned store and can be inspected, exported, or reset in Settings.

## Major components

| Component | Current responsibility |
|---|---|
| `SecurityEngine` | Main-actor application state, full scans, app-level correlation, alerts, explanations, and statistics. |
| `MonitorCoordinator` | Five-second process checks, scheduled full scans, and ownership of the FSEvents YARA watcher. |
| `ThreatCorrelator` | Bounded signal window, deterministic rules, suppression, trusted-process adjustment, and incident deduplication. |
| `DeepScanner` | Candidate enumeration, contextual YARA classification, progress, cancellation, and scan results. |
| `YARAEngine` | Rule validation, compilation, and bounded libyara scanning. |
| `NickExtension` | Endpoint Security events, authorization decisions, file scanning, ransomware/FIM/privacy/email/USB monitoring, and quarantine. |
| `NickNetFilter` | Observation-only socket-flow classification and bounded local event storage. |
| `RuntimeCompare` | Local before-and-after snapshots, comparison, sanitization, and export. |
| `AlertExplainer` | Human-readable explanation using Apple Foundation Models; untrusted context is bounded and delimited, and generated text has no detection or enforcement authority. |
| `SignalTelemetry` | Optional, size-capped local JSONL export. It is off by default, user-writable, and never read as detection or learning input. |
| `IncidentStore` verdict learning | Optional expiring review-tier priority adjustment from authenticated user verdicts. It is off by default, local, visible, capped per signing identity, and has no enforcement authority. |

## Apple frameworks and system APIs

The current source uses SwiftUI, AppKit, Observation, SwiftData, Endpoint
Security, Network Extension, Network, System Extensions, Service Management,
Security, CryptoKit, Foundation Models, User Notifications, AVFoundation,
CoreMediaIO, CoreAudio, IOKit, FSEvents/CoreServices, SQLite, and BSD/Darwin
process and filesystem APIs. Sparkle supplies signed application updates.

Core ML is present in inactive behavioral-scoring infrastructure. No production
model is bundled, Release builds can load only from the signed app bundle, and
missing or non-production models cannot return a score. The live correlation
path does not construct or invoke the scorer.

## Privileges and permissions

- `NickExtension` requires Apple's Endpoint Security client entitlement and
  user approval for its system extension.
- `NickNetFilter` requires the content-filter-provider system-extension
  entitlement and user approval.
- The parent application requires permission to install system extensions.
- Full Disk Access is needed for protected system and supported mail data.
- Notifications require user approval.
- Nick cannot grant these approvals itself.

The main application is not App Sandbox confined. Privileged Endpoint Security
and quarantine operations remain in `NickExtension`, outside the UI process.

## Trust and process boundaries

### Main app to Endpoint Security extension

The app and Endpoint Security extension communicate over `NSXPCConnection`.
The extension's listener requires the exact signed identity of the Nick app
(bundle identifier, Apple-issued certificate chain and team identifier) before
a connection reaches Nick's code. The expected identity is part of the signed
extension bundle; if it is missing, the listener does not start and the health
record reports it. Requests and events use typed XPC methods with JSON-encoded
value payloads.

The extension exposes status, reviewed allow/block actions, quarantine
operations, FIM baseline rebuilding, canary deployment, and bounded event
replay. It does not offer a general file-scan request: user-selected scans and
Deep Scan run in the app with the user's permissions.

The quarantine vault and extension databases live under
`/Library/Application Support/com.ehsanazish.nick`. The extension health
record there is readable by the app; persisted endpoint events are kept in a
separate subdirectory readable only by the extension and are delivered to the
app over XPC. Quarantine restore uses descriptor-based operations, refuses a
destination path that has been redirected through a symbolic link, and
restores the recorded ownership and permissions with special privilege bits
removed. Reviewed file actions include the recorded SHA-256 digest. Quarantine
writes a pending index record and recovery receipt before moving content.
Startup reconciliation can complete an interrupted index commit only when the
receipt, locked file and digest agree. Restore refuses incomplete or altered
content. Cross-volume transfers are safely refused before changing the original.

File-integrity hashing streams content and distinguishes empty, missing and
unavailable files. Persisted coverage records prevent restart from silently
accepting new content in previously monitored empty or absent locations.
Acknowledgements use a recovery journal. Persistence snapshots also retain
provider availability so an unreadable source cannot imply a removal.

### Network extension

The Network Extension receives socket-flow metadata from macOS. It shares only
bounded configuration, health, and observation records with the parent app. It
does not receive file contents and does not send flow data to a Nick-hosted
service.

### Explicit outbound boundaries

Detection and analysis are local by default. Network activity in current source
is limited to explicit product functions:

- Sparkle update checks and downloads;
- an optional webhook configured by the user;
- links opened by the user;
- files the user manually exports and chooses to transmit.

Nick has no active hosted detection service or automatic security-telemetry
uploader. Optional training telemetry is disabled by default and stored locally
until the user exports it. Optional verdict learning is also entirely local;
its export is a user-selected file operation.

## Enforcement boundaries

- Exact curated hash evidence can be used for automatic file denial.
- Heuristic and ordinary YARA behavior matches are review findings unless the
  user explicitly blocks the reviewed file.
- Quarantine requests re-scan the current file before moving it.
- Ransomware response requires ransomware-specific evidence; entropy or file
  volume alone does not justify automatic action.
- Network Extension findings never interrupt traffic in the shipping provider.
- Language-model output never determines enforcement.

## Built but not active

The repository contains code that is not part of the current live product path:

- `BehavioralScorer`, feature extraction, and Core ML integration: no trained
  production model is bundled; non-production models fail closed; and the
  correlator does not invoke the scorer.
- `NickHelper`: the read-only helper target exists, but current builds do not
  embed its LaunchDaemon definition and the app has no live helper XPC client.

See [the roadmap](ROADMAP.md) for planned work.

## Signed threat intelligence and bundled catalog

Signed intelligence is active in 5.1.7. Its embedded trust anchor validates
updates from the configured production endpoint. Accepted hash generations
replace their own prior generation in one transaction with a retryable version
update. Withdrawals preserve independently sourced local and bundled matches.
Legacy rows without sufficient source identity are retained conservatively.

The bundled offline exact-hash catalog originated in Nick 5.0. It contains a
snapshot of 25 entries retrieved on October 9, 2026. Twenty-four macOS hashes come
from four family-specific ESET IOC lists under BSD-2-Clause; EICAR remains a
low-severity Test-family entry. The catalog enforces a 5,000-entry maximum and
rejects malformed or duplicate entries as a whole. Its provenance manifest is
bundled beside the catalog. Signed threat-intelligence updates supplement the
offline catalog. The ESET BSD-2-Clause notice ships inside the app and
extension bundles and is readable in Settings → Acknowledgements.

## Known product limits

- Nick cannot guarantee detection of every threat.
- First execution of a novel file can occur before its background YARA result.
- The Network Extension observes destinations but does not block traffic.
- Size, timeout, concurrency, retention, and scan-location limits intentionally
  bound resource use and therefore bound coverage.
- Runtime Compare is observational and does not certify compliance or remediate
  MDM state.
- Nick does not inspect encrypted traffic or page content.
- Attacks that occur before Nick and its approved extensions are running are
  outside its observation window.
- Kernel compromise, physical access, and macOS vulnerabilities are outside the
  guarantees of this userspace application.

Security vulnerabilities should not be opened as public issues. Follow
[SECURITY.md](../SECURITY.md) for private reporting.
