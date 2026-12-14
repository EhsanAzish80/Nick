<p align="center">
  <img src=".github/NickIcon.png" width="144" alt="Nick app icon">
</p>

<h1 align="center">Nick</h1>

<p align="center">
  Open-source, local-first Mac security that explains what happened, why it
  matters, and what to do next.
</p>

<p align="center">
  <a href="https://github.com/EhsanAzish80/Nick/actions/workflows/ci.yml"><img src="https://github.com/EhsanAzish80/Nick/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <a href="https://github.com/EhsanAzish80/Nick/releases/tag/v5.1.7-build5147"><img src="https://img.shields.io/badge/release-v5.1.7%20%285147%29-blue" alt="Latest release: 5.1.7 build 5147"></a>
  <a href="https://codecov.io/gh/EhsanAzish80/Nick"><img src="https://codecov.io/gh/EhsanAzish80/Nick/branch/main/graph/badge.svg" alt="Code coverage"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=EhsanAzish80_Nick"><img src="https://sonarcloud.io/api/project_badges/measure?project=EhsanAzish80_Nick&metric=alert_status" alt="SonarCloud quality gate"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--only-blue" alt="AGPL-3.0-only license"></a>
  <img src="https://img.shields.io/badge/macOS-26%2B-black?logo=apple" alt="macOS 26 or later">
</p>

<p align="center">
  <a href="https://nick.3nsofts.com/"><strong>Website and screenshots</strong></a>
  ·
  <a href="https://github.com/EhsanAzish80/Nick/releases/latest">Download Nick</a>
  ·
  <a href="#first-run-and-permissions">First-run guide</a>
  ·
  <a href="Documentation/README.md">Documentation</a>
  ·
  <a href="SUPPORT.md">Support</a>
</p>

## Latest update

[Nick 5.1.7 build 5147](Packaging/Release/v5.1.7-build5147/RELEASE_NOTES.md) improves mount handling, validated app-owned cookies, compiler output classification and window responsiveness. The release notes disclose incomplete backup/mount validation, event-loss observations and remaining write costs.

## About Nick

Nick is an open-source macOS security application built to make advanced
protection understandable. It combines Apple's Endpoint Security and Network
Extension frameworks with YARA malware scanning, behavioral correlation,
system-hardening checks, email attachment inspection, quarantine, and
human-readable alerts.

Detection and analysis run on your Mac. Nick has no hosted detection service.
See [what stays on your Mac](#what-stays-on-your-mac) for the data and network details.

Unlike a simple scanner, Nick correlates app-level signals from process,
persistence, system, capture-device, filesystem, and connection monitors. The
Endpoint Security and Network Extension paths maintain their own event flows
rather than feeding every observation into one global correlator. A single
unusual event can be explained without automatically being called malware;
stronger evidence can be reviewed, blocked where enforcement permits,
quarantined, and presented with a clear next action.

Nick also includes Runtime Compare: a local, read-only workflow for capturing
the Mac before and after a restart, installation, removal, MDM migration, VPN
change, or security configuration change. It compares stable evidence rather
than raw PIDs and timestamps, reports missing sensor visibility explicitly, and
exports sanitized Markdown or JSON support bundles.

<a id="first-run-and-permissions"></a>

## What to expect in the first five minutes

![Nick’s System Integrity Audit view in Advanced mode](Documentation/images/nick-system-audit.webp)

This is an example of Nick after setup. See more app screenshots on the
[Nick product page](https://nick.3nsofts.com/).

On a fresh install, the walkthrough shows the approvals still needed. macOS
may skip prompts you already approved.

1. **Notifications.** Click **Get Started** on the welcome screen. macOS may
   ask whether Nick can show alerts. You can decline and review findings in
   **Activity**.
2. **Endpoint Security.** Follow Nick’s setup prompt and approve
   **NickExtension** in System Settings. This enables real-time process and
   file monitoring.
3. **Full Disk Access.** Open the pane from Nick’s walkthrough and turn on
   **Nick** and **NickExtension**. This lets Nick scan protected locations,
   including supported Apple Mail and Outlook attachment folders for Email
   Guard. Email Guard uses this approval for protected mail access. macOS
   may ask you to quit and reopen Nick.
4. **Network Filter (optional).** If you enable Network Protection, approve
   **NickNetFilter** when macOS asks. It checks destinations on your Mac and
   shows findings in **Network Activity**. Traffic continues normally.
5. **Check your setup.** Open **Home** to see which protections are active or
   still need attention. Run **Scan → Quick Check** for a first look at
   common security settings and startup items.

If setup does not complete, see [Support](SUPPORT.md). If Nick flags something
you recognize, use the dedicated
[false-positive report](https://github.com/EhsanAzish80/Nick/issues/new?template=false_positive.yml).

## What stays on your Mac

| Feature | Where the data goes |
|---|---|
| File and attachment scanning, process and destination analysis, findings, and quarantine | Processing and evidence stay on your Mac by default. Nick does not automatically upload file or attachment contents, browsing history, process activity, or security telemetry. |
| App and protection updates | Nick makes download requests for Sparkle updates and signed protection intelligence. These requests do not include scan results or incident history. |
| Optional webhook | If you configure a webhook, Nick sends eligible alert details to the endpoint you choose. |
| Exports and external links | Exported reports stay local until you share them. Opening an external link connects to that site in your browser. |

## Start simple, go deeper when needed

Nick opens in **Simple mode**. It focuses on five destinations:

- **Home** — one clear protection state and recent activity;
- **Scan** — Quick Check, Full Scan, or a specific file, app, folder, or drive;
- **Activity** — alerts, quarantined files, and blocked launches in one timeline;
- **Protection** — plain-language status and direct fixes for paused protections;
- **Storage** — storage opportunities and reviewed cleanup actions, powered by
  JunkYard.

**Advanced mode** keeps the full process, network, persistence, rule, Runtime
Compare, Storage, and diagnostic views. Switch at any time from the toolbar
or with `Shift-Command-A`.

Nick is not a promise that every threat can be detected. Its goal is to combine
Apple security frameworks, local scanning, and explainable evidence without
turning every unusual developer or system action into a malware claim.

## Protection layers

| Layer | What it does |
|---|---|
| Real-Time Protection | Observes process and file activity through Apple's Endpoint Security framework. |
| Malware Scanner | Uses YARA rules for on-demand, real-time, email, and external-volume scanning. |
| Behavioral Detection | Correlates process, persistence, filesystem, privacy, and network signals. |
| Scam Guardian | Observes connection destinations and reports matching evidence through Network Activity and the incident pipeline. |
| Email Guard | Screens supported local mail attachment formats and reports matching mail heuristics for review. |
| Ransomware Shield | Watches sentinel files and suspicious high-volume file changes. |
| System Audit | Checks SIP, FileVault, Gatekeeper, firewall, updates, XProtect, and persistence. |
| Threat Timeline | Keeps a bounded, searchable record of relevant security activity. |
| Quarantine | Re-verifies and isolates actionable files while preserving recovery information. |
| Storage | Explains disk usage and offers reviewed, opt-in cleanup actions. |
| Runtime Compare | Captures before-and-after runtime evidence and exports sanitized support bundles. |

### Endpoint Security

The `NickExtension` system extension uses Apple's Endpoint Security framework
to observe file and process activity. It performs YARA and behavioral checks
and reports activity to the main app. A known exact hash can be checked within
a bounded pre-launch budget and denied before execution. A novel YARA finding
is normally produced after the authorization response and is presented for
review rather than silently blocked.

### Malware scanning and quarantine

- Vendored libyara 4.6.0 with Nick's macOS behaviour heuristics and family
  signatures from vetted, redistributable sources (`Rules/families`).
- Nick 5.0 includes a deliberately small offline exact-hash
  catalog: 25 entries retrieved on October 9, 2026 (24 macOS malware IOCs from
  ESET's BSD-licensed research repository plus the low-severity EICAR test
  hash). It is a curated snapshot, not a comprehensive malware database.
- On-demand, real-time, email attachment, and external-volume scanning.
- Confidence-aware results: heuristic matches are shown for review; only
  actionable matches can be blocked or quarantined.
- File actions bind the reviewed path to its SHA-256 digest. Quarantine checks
  the selected content, persists recovery metadata and verifies content before restore.
- Manual and Deep Scan retain positive findings when another detector fails
  and display incomplete or interrupted coverage.
- Alerts show the file name, path, matching rule, source, recommended action,
  and relevant controls.

### Behavioral detection

Nick correlates process, persistence, network, file, and privacy signals rather
than treating every unusual event as malware. Coverage includes suspicious
parent-child chains, living-off-the-land tools, reverse-shell patterns,
unsigned executables in writable locations, persistence changes, and unexpected
camera or microphone activity.

### Scam Guardian

The optional `NickNetFilter` system extension uses Apple's Network Extension
content-filter APIs to evaluate connection destinations with bundled
lookalike-domain checks and verified signed intelligence. Matching observations
can enter Nick's incident pipeline. Built-in reserved test observations receive
a test label. Traffic is allowed by the shipping network filter. It examines
connection metadata and keeps page contents, URL paths, query strings and
payloads outside its inspection scope.

### Email Guard

Email Guard monitors supported local directories for Apple Mail, Outlook,
Thunderbird, Spark, Mimestream and Airmail through the Endpoint Security
extension. It screens supported Office, HTML and script attachment formats,
with a 100 MiB real-time limit per file. Matching bundled mail heuristics
produce review findings. Independent actionable signatures retain their
existing response policy.

Active coverage requires current extension health, Full Disk Access and all
five bundled mail rules. Oversized attachment writes are counted and explained
in protection status. Coverage depends on supported local files and formats;
remote-only messages and attachments outside those limits can remain unchecked.

### System and privacy monitoring

- SIP, FileVault, Gatekeeper, firewall, XProtect, and update checks.
- LaunchAgent, LaunchDaemon, login-item, cron, and other persistence checks.
- Process and active-connection views with human-readable context.
- File-integrity and ransomware sentinel monitoring.
- Privacy permission and capture-device change monitoring.
- Bounded Threat Timeline and exportable security reports.

### Storage and maintenance

- Disk-usage analysis and reviewed cleanup recommendations.
- Separate counts for items moved to Trash, skipped and failed; unresolved
  items remain available for review.
- Background work uses reduced cadence when Nick is not active.
- Bounded caches, event stores, and scan concurrency.
- A bundled native uninstaller removes Nick, its protection components,
  generated data, settings, and installed applications.

### Runtime Compare and network diagnostics

Runtime Compare captures two bounded snapshots of the same Mac and explains
what changed across:

- processes and persistent startup items;
- listening ports and observed connection destinations;
- Endpoint Security and Network Extension inventory;
- provider and sensor health.

Comparisons can pause across a restart and resume after Nick opens again.
Findings distinguish observed evidence, inference, and information Nick could
not confirm. Cross-restart process churn is suppressed, overlapping retiring
extension generations are coalesced, and incomplete providers produce a
visibility warning instead of unsupported findings.

Support bundles are generated locally. Sanitized export redacts identifying
paths, hostnames, addresses, and account-specific values while retaining the
technical structure needed for diagnosis. Runtime Compare does not remediate
MDM state, certify compliance, collect fleet data, or enforce network policy.

## Product principles

- **Local by default.** Detection and correlation happen on the Mac.
- **Evidence before alarm.** Unusual behavior is explained without pretending
  that every anomaly is malware.
- **Actionable alerts.** Alerts identify the relevant file, process, rule,
  source, recommended response, and available controls.
- **Verified protection.** Installation alone is never shown as a healthy
  protection state; components must report current runtime health.
- **User-controlled remediation.** Cleanup, quarantine, permissions, and
  optional network filtering remain visible decisions.

## Architecture

Nick ships as a signed application bundle containing two system extensions:

```text
Nick.app
├── SwiftUI application
│   ├── SecurityEngine and MonitorCoordinator
│   ├── Smart Scan, Alerts, Timeline, Quarantine, and Runtime Compare
│   └── Setup, settings, Sparkle updates, and maintenance
├── NickExtension.systemextension
│   ├── Endpoint Security client
│   ├── YARA and behavioral scanning
│   ├── Email Guard, ransomware, integrity, and privacy monitors
│   └── authenticated XPC service
└── NickNetFilter.systemextension
    ├── Network Extension content filter
    ├── Scam Guardian and signed destination policy
    └── privacy-safe health and observation events

Nick Uninstaller.app
└── guided removal and cleanup
```

The main architectural rule is that installation is not treated as proof of
protection. Smart Scan and setup show a green state only after the relevant
component reports current health.

For implementation details and trust boundaries, see
[Architecture guide](Documentation/ARCHITECTURE.md).

## Requirements

- macOS 26 or later.
- Xcode 26 or later for source builds.
- A Mac capable of running macOS 26.
- Apple-approved Endpoint Security and Network Extension entitlements for
  signed system-extension builds.

## What changed in 5.1.7

Build **5132** adds notification threshold/count corrections, background processing improvements, YARA 4.6.0 and 85 reviewed bundled rules, plus a focused ESET rule-source self-match correction. Existing enforcement and incident evidence remain intact. See the [5132 release notes](Packaging/Release/v5.1.7-build5147/RELEASE_NOTES.md) for validation and remaining limitations.

Build **5126**, released December 2, corrects the misleading Remote Login
Unknown description and repeated fix prompts. Unverified settings remain
visible with clear wording. The correction was confirmed after private
installation and all 1,241 local Xcode tests passed. See the
[build 5126 release notes](Packaging/Release/v5.1.7-build5126/RELEASE_NOTES.md).

Nick 5.1.7 (build 5125) was released on December 1, 2026.

- Improve menu-bar opening and Activity responsiveness.
- Recognize verified simulator, cloud, updater and Gradle rename workflows, and match deployed canaries by their original path.
- Add exact, seven-day notification preferences for eligible protected observations.
- Restore Email Guard attachment review and verify its five bundled mail rules before showing active coverage.
- Recover quarantine records after interrupted writes and verify reviewed content before quarantine or restore.
- Apply signed hash generations atomically, reject obsolete cached decisions and recheck current policy before automatic action.
- Preserve positive scan findings when another detector fails. Report incomplete coverage, unavailable integrity and persistence data, and actual cleanup outcomes.

The original build 5125 candidate passed 1,237 Xcode tests and 50 scorecard-reader tests. Its
installer and disk image passed signing, Apple notarization and Gatekeeper
checks. The public downloads and signed appcast were verified. Final-package
live-mail testing and the historical Backblaze/Time Machine and intermittent
stall investigations remain open.

See the [release notes](Packaging/Release/v5.1.7/RELEASE_NOTES.md) and
[verification record](Documentation/Releases/5.1.7-CHECKLIST.md).

## Installation

### Published release

The current stable release is **Nick 5.1.7 (build 5147)** for macOS 26 and later.

1. Download the notarized Nick installer package from
   [the latest GitHub release](https://github.com/EhsanAzish80/Nick/releases/latest).
2. Open the signed installer package and complete installation.
3. Launch Nick from `/Applications`.
4. Follow the setup walkthrough. macOS requires explicit user approval for
   system extensions, Network Extensions, and Full Disk Access.
5. On Home, confirm that each enabled protection reports current health, then
   run Quick Check.

Sparkle updates use the same signed package directly.

## Building from source

Clone and open the checked-in Xcode project:

```sh
git clone https://github.com/EhsanAzish80/Nick.git
cd Nick
open Nick.xcodeproj
```

Build without signing:

```sh
xcodebuild build \
  -project Nick.xcodeproj \
  -scheme Nick \
  -destination "platform=macOS" \
  CODE_SIGN_IDENTITY="" \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGNING_ALLOWED=NO
```

Run the complete test suite with coverage:

```sh
xcodebuild test \
  -project Nick.xcodeproj \
  -scheme Nick \
  -destination "platform=macOS" \
  -enableCodeCoverage YES \
  -resultBundlePath TestResults.xcresult \
  CODE_SIGN_IDENTITY="" \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGNING_ALLOWED=NO
```

Unsigned builds are compile and unit-test evidence only. They cannot prove that
Endpoint Security or Network Extension installation works.

## Release and update distribution

The production release pipeline is documented in
[Packaging/README.md](Packaging/README.md). In summary:

- `Packaging/release.sh` builds, signs, notarizes, staples, and validates the
  installer package.
- `Packaging/build-dmg.sh` creates the notarized manual-download disk image.
- Sparkle reads `https://3nsofts.com/nick/appcast.xml`.
- The appcast enclosure must reference the exact, unmodified signed package.
- Manual website and GitHub downloads may use the disk image.

Current build 5147 release notes are in
[Packaging/Release/v5.1.7-build5147/RELEASE_NOTES.md](Packaging/Release/v5.1.7-build5147/RELEASE_NOTES.md).

## Quality gates

GitHub Actions builds all shipping targets, runs the test suite with coverage,
uploads the Xcode result bundle to Codecov, and, when `SONAR_TOKEN` is
configured, converts Xcode coverage and runs CI-based SonarCloud analysis.

Project coverage measures production targets only; test-source targets are
excluded so executing the tests cannot inflate the headline percentage. The
current project target is a 15% honest baseline. Patch coverage is reported as
an informational signal while coverage expands around legacy UI and
platform-integration code.

Repository settings required for hosted analysis:

- `CODECOV_TOKEN` repository secret.
- `SONAR_TOKEN` repository secret.
- SonarCloud Automatic Analysis disabled so CI-based coverage is used.

Vendored libyara sources and generated build, package, and result artifacts are
excluded from SonarCloud ownership and coverage calculations.

## Uninstalling

Use Settings → Uninstall Nick or run `/Applications/Nick Uninstaller.app` for
complete removal of active protection, application data, preferences, installed
components, and both application bundles. Finder can move Nick.app to the
Trash, but that removes only the app bundle. macOS can retain a disabled
privacy-list row after the executable is removed; that row is system-owned UI
state and does not mean the extension remains installed.

## Documentation

- [Engineering case study: Building a Local macOS Endpoint Security Monitor in Swift](https://3nsofts.com/insights/building-local-macos-endpoint-security-monitor-swift)
- [Documentation index](Documentation/README.md)
- [Changelog](CHANGELOG.md)
- [Architecture and security boundaries](Documentation/ARCHITECTURE.md)
- [User and operator guide](Documentation/USER_GUIDE.md)
- [Development and CI guide](Documentation/DEVELOPMENT.md)
- [Release checklist](Documentation/RELEASE_CHECKLIST.md)
- [Roadmap](Documentation/ROADMAP.md)
- [Contributing](CONTRIBUTING.md)
- [Support](SUPPORT.md)
- [Security policy](SECURITY.md)
- [Security audit record](Documentation/SECURITY_AUDIT.md)

## Project status

Nick 5.1.7 (build 5147) is the current production release. Its
[verification record](Documentation/Releases/5.1.7-build5132-CHECKLIST.md) lists completed
checks and remaining installed validation. Future work includes the historical
intermittent UI and kernel-termination investigations and full backup-workload
confirmation.

## License

Nick is licensed under the
[GNU Affero General Public License v3.0](LICENSE).

## Acknowledgments

Nick uses YARA and builds on public macOS security research, including the work
of the Objective-See Foundation and the wider macOS security community. Its
small bundled macOS hash catalog includes ESET malware-ioc data under the
BSD-2-Clause licence; the complete notice is shipped in the app and shown in
Settings → Acknowledgements.

### Community contributions

Special thanks to [@prismatic7](https://github.com/prismatic7) for the detailed
Backblaze reports, diagnostics, measurements, and technical feedback in
[issue #122](https://github.com/EhsanAzish80/Nick/issues/122) and
[PR #127](https://github.com/EhsanAzish80/Nick/pull/127). Their contribution
helped us identify and address scan-memory retention, repeated credential
attribution, creation-tracking CPU costs, and deferred authorization/watchdog
weaknesses.
