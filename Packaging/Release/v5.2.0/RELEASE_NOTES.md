# Nick 5.2.0 (5162) — stability and protection improvements

This update strengthens selected default-mode protections and improves Nick's handling of repeated findings and development activity.

## Protection and reliability
- Block narrowly scoped browser credential, SSH private-key and eligible login Keychain reads by untrusted actors in default mode. Preserve validated owner/helper and platform-reader allowances and the emergency stop.
- Enable the existing signed-policy ransomware rename burst block in default mode.
- Reduce repeated attribution work, snapshot-encoding CPU and credential-event write amplification while retaining durable evidence.
- Reconcile retained endpoint threats after transient app-ingestion failures. Reviewed repeats retain their verdict and may reach the whole incident snapshot through the existing 15-minute batch.
- Recognize validated Apple installer SDK finalization and narrowly scoped iCloud bird stringsdata staging without exempting untrusted lookalikes or encrypted replacements.
- Expand the offline catalog to forty sourced indicators and improve cross-volume quarantine-failure guidance.

## Validation and limits
The exact 5162 installer is signed, notarized, stapled and Sparkle-signed with the existing key. Integration CI passed on its source commit. The installed focused check confirmed the same fresh EICAR event identity, hash, path and process in the retained journal and, after the documented batch, the incident store. The reviewed verdict was preserved. Original reports remain retained.

Eight other focused protection/control results are reused from 5160. The bird correction has 55 passing local tests and green CI; no new matching bird alert was observed in the focused window, but live branch coverage was not established.

The independent held-out exact-hash catalog comparison remains 0/40. This does not measure YARA or behavioral effectiveness. No numeric protection rating, new full-day resource result or full Backblaze workload claim is made. Cross-volume quarantine and restore transactions, downloader follow-on correlation, the new download/chmod/launch detector and AUTH_COPYFILE-specific protection remain deferred.

macOS 26 or later. Universal Apple silicon and Intel package.
