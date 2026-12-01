# Nick 5.1.7 — clearer alerts and safer file handling

Release **5.1.7 (5125)** for macOS 26 and later.

- Improve opening Nick from the menu bar and rendering the Activity timeline.
- Recognize verified simulator, cloud, system-asset, updater and Gradle rename workflows. Match deployed canaries by their original path.
- Add exact, seven-day notification preferences for eligible protected observations.
- Restore Email Guard review findings for supported attachments. Verify all five mail rules before showing active coverage and report attachments exceeding the 100 MiB real-time limit.
- Make quarantine records recoverable after interrupted writes and verify reviewed file contents before quarantine or restore. Cross-volume quarantine safely preserves the original.
- Recheck current policy before automatic remediation. Bind cached decisions to the committed threat catalog and apply signed hash updates atomically with retry and withdrawal support.
- Preserve positive scan findings when another detector fails and show incomplete coverage. Improve integrity baselines and persistence comparisons when files are missing or unreadable.
- Report successful, skipped and failed storage cleanup actions accurately and label built-in network test observations.
- Correct the known rule-source archive heuristic while retaining independent signatures and mixed-payload detection.
- Reduce extension-health history writes through bounded lossless compression and improve termination diagnostics.

## Validation and remaining investigations

The final combined candidate passed all **1,237 Xcode tests**, with zero failures or skips, and all **50 scorecard-reader tests**. Earlier installed private checks confirmed normal menu-bar opening and active protection. WhatsApp reopening produced no new cookie denial; the historical denial was not reproduced.

Historical intermittent GUI stalls, kernel terminations and the full Backblaze/Time Machine workload remain open investigations. Earlier short captures do not establish a whole-day write budget. The latest Email Guard changes have regression coverage; live-mail validation on the final installed package remains pending.

Thank you to [@prismatic7](https://github.com/prismatic7) for the detailed measurements and careful reports that helped guide this work.
