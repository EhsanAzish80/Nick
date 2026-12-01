# Nick 5.1.7 — scoped alerts and app responsiveness

Release: **5.1.7 (5124)** for macOS 26 and later.

- Improve activity rendering and opening the existing main window from the menu bar.
- Recognize narrowly scoped simulator, cloud, system-asset and Gradle rename workflows, while retaining unrelated ransomware checks.
- Avoid treating backup copies as deployed canaries.
- Correct a known rule-source archive heuristic; retain other signatures and mixed-payload detection.
- Add exact, seven-day notification preferences for eligible protected observations. Enforcement and durable evidence remain unchanged.
- Reduce extension-health history writes through bounded lossless compression and improve updater, persistence and termination diagnostics.

## Validation and limits

The combined private candidate passed 1,162 local Xcode tests, followed by six final hardening regressions. Installed checks confirmed normal menu-bar opening and active protection. WhatsApp reopening produced no new cookie denial; the original historical denial was not reproduced.

Historical intermittent GUI stalls, kernel terminations and the full Backblaze/Time Machine workload remain open investigations. The short installed capture does not prove a whole-day write budget. This release contains scoped verified fixes, not blanket actor exclusions or trust-policy changes.
