# Private 5.1.7 candidate, build 5122

Based on the exact private 5121 source, plus PR #163 bounded private window-activation tracing and PR #167 authorization-test prerequisite validation. No PR is merged. No additional activation, protection, trust or settings change. The 5121 installed checklist remains applicable; unexercised checks remain pending.

Apply `PrivateTest.xcconfig` to all packaged components. Preserve the exact source commit, input hashes, Xcode results, archive, matching dSYMs and signed/notarized package. Distribution is local to Ehsan for installed testing, without an appcast, website or public release.

For #139, use the window normally without native UI inspection. Capture unified-log entries for subsystem `com.ehsanazish.nick`, category `WindowActivation`, during a short reproduction interval. The private recorder observes existing behavior only, is armed five seconds per open/close request and has a lifetime cap of 256 scalar entries including a final capacity marker. No titles, paths or alert IDs are emitted. Preserve the GUI process identity and installed build with the trace. Restart only the GUI if a new capture is needed after exhausting the cap; do not restart or inspect the ES extension.

Verify installed app and both active extension builds independently after installation. Preserve protection settings, watch unexpected restart identities, and use passive observations only. No full scorecard, soak, merge or public release.
