# Private 5.1.7 candidate, build 5123

Based on the exact private 5122 source plus #170/#168 source-evidence correction and #171/#169 lossless health-publication encoding. The successful 5122 activation evidence is included; there is no new activation behavior change. #167's test-only prerequisite was already in 5122. No PR, main or release branch is merged.

Use `PrivateTest.xcconfig` for all packaged components. Preserve exact source, input hashes, Xcode results, archive/dSYMs, signed package and notary evidence. Local installation only; no public link, release, appcast or website update.

## Installed gates

Verify app and both activated/enabled extensions as 5123 independently. Preserve protection settings and process/restart identities. No full scorecard or soak.

1. Health: bounded passive counter comparison using the version-aware `Scripts/diagnostics/read-extension-health.py` decoder. The raw disk file may be a compressed JSON envelope; do not treat absent raw diagnostic histories as data loss. XPC/restart readers must expose the complete snapshot with unchanged 30-second heartbeat freshness. Compare actual stored bytes and publication counts; report health versus store/journal totals separately. Installed total-budget success is not implied by synthetic tests.
2. YARA: the focused Xcode exact-archive and mixed-payload regressions must remain green. Do not restore the old quarantined archive or write an active harvesting fixture into a real directory. Any installed sample test needs a bounded declared inert fixture and evidence capture first.
3. Preserve the successful user-operated menu-bar result on 5122; collect bounded activation logs only if a new failure occurs, without UI inspection.
4. Remaining natural updater/notification-preference/persistence checks retain their issue-specific gates. Do not label historical WhatsApp or Backblaze causes as proven fixed.

This package changes health's on-disk representation and provides a compatible local reader; legacy JSON remains supported. No change to incident-store durability, acknowledgement, health cadence, enforcement or trust policy.
