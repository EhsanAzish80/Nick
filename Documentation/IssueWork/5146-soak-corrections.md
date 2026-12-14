# Corrections from final 5146 soak evidence

No repeat soak, installer, build number, merge or release is authorized by this work. Test builds use isolated DerivedData on LaCie. Each correction stays in its own commit.

1. Callback blocking: mount admission returns without querying filesystem metadata; classification runs on a serial utility worker. Duplicate mounts coalesce, pending unmount cancels, same-path remount cannot revive an old generation, and rejected volumes never enter external-path containment. A stalled resolver must not stall callback admission or unmount. Replace the observed Foundation size metadata call with POSIX stat without changing the keychain size bound.
2. Writes: reduce bytes per durable incident snapshot without losing revisions/history or weakening path/permission checks. Reduce heartbeat physical-write overhead without enlarging freshness windows or dropping diagnostics. Existing and new round-trip, revision conflict, legacy migration, corruption, permissions and health payload tests must pass. No 50 MB/day claim without measured evidence.
3. iCloud staging: only verified Apple bird, same-user UUID/numeric FileProvider staging -> exact CloudDocs/session/i synthetic hex file names. Preserve arbitrary document, wrong actor/signature, cross-user, malformed slot and encrypted-rename detections. The exact .py report becomes a positive regression.
4. Pressure wording: retain review severity and integrity signal; describe dropped optional observation analysis and unchanged enforcement. Do not claim reconnection. Cover fresh and legacy stored alerts in Simple and technical text; real protection-gap wording must remain unchanged.

A focused test failure blocks that change. Inconclusive evidence means defer the affected change, never automatically rebuild/repeat an installed round. End with one recommendation for Ehsan to decide.

## Compatibility and measured limits

Incident compression is an optional `payloadEncoding: zlib-v1` disk representation, with both stored and expanded lengths checked and a 16 MiB expansion cap. Schema-1 snapshots without encoding continue to load. XPC responses remain the original uncompressed schema-1 record, and settings files remain uncompressed. Revisions, incident IDs, actions, tombstones and payload bytes are retained; no live history is edited by these source changes. Older extensions cannot read a compressed disk payload: a downgrade requires exporting the plain record through the updated loader first. Do not deploy this format without accepting that rollback limitation.

Network Filter publication changes from ten to fifteen seconds; the existing thirty-second staleness check is unchanged. No health fields are removed. The ES health publication and event journal cadence are unchanged. This reduces one cost but does not establish the combined physical write budget.

A read-only encoding estimate over the 24 unique saved soak snapshots reduced their aggregate representation from 8,520,099 to approximately 3,704,884 bytes (56.5 percent). This is a representation estimate, not measured post-change process I/O or a 50 MB/day pass. It must not be extrapolated into release approval. The deadline fix removes the observed synchronous volume-resolution path; it does not prove every possible deadline failure is resolved. Saved soak evidence remains the acceptance evidence; no repeat soak is planned.
