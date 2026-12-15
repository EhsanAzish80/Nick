# Bounded next-release closeout

This release contains #220 (XProtect evidence), #223 (Advanced File Integrity review) and the narrowed #222 (source-match correction plus new remediation identity fields). #203 and other development work stay out of this release.

Already verified on private 5151: matching app and both active extensions, healthy startup, XProtect comparison, Advanced-only integrity navigation, 45 selected known-fixture records acknowledged with original evidence retained, noop/Zoom left pending, and app restart/reconnection without acknowledged entries returning. This does not claim a system-extension restart or a new full-day soak.

#222 closeout removes the deferred Recheck Detection/journal recovery feature. Its source correction and positive-control payload tests are retained; native and raw-product gates must pass on the new head and CI must pass before recommending merge. Old hashless incidents are not migrated or certified clean.

Next decisions, in order:

1. Review and explicitly approve merge of the narrowed #222 into release/next after green CI.
2. Build one private candidate from that exact final release commit; record commit, version/build, package hash, Apple receipt and dSYMs. No automatic rebuild after inconclusive installed evidence.
3. On that same candidate, verify both extensions and normal startup, the absence of the deferred recheck action, and the unchanged Advanced-only integrity flow. Retest only differences from accepted 5151. Do not reopen old findings, repeat the 45-record review, acknowledge noop/Zoom, or reset the baseline.
4. Present one release recommendation with the native/CI results and existing resource/backup limitations. Publish only after the user's release decision.

Draft user-facing notes are in CHANGELOG.md under Unreleased. No public release, website/appcast update, unrelated PR, new feature or long soak is started by this closeout.
