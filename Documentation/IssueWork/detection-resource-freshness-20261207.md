# Detection-resource freshness review — 2026-12-07

## Bundled hashes

Reviewed ESET malware-ioc commit `1889c1d8eecdf4cf2b4e936a380d5d8ceceda281`
(December 1) against the four pinned macOS family lists: DazzleSpy 3, GMERA 9,
Keydnap 9 and CloudMensis 3. All 24 malware hashes are identical to the bundled
snapshot. The 25th bundled entry is the low-severity EICAR test hash. No samples
were downloaded. Catalog version, retrieval date, hashes and severity remain
unchanged; provenance records the separate review date instead.

## Public signed feed

Read-only download of `https://3nsofts.com/nick/threat-intelligence/current.json`
verified with the configured Ed25519 public trust anchor. Generation 3 was issued
2026-11-04T12:11:14.007Z and expires 2027-02-02T12:11:14.007Z. It contains 26
hashes, zero domains, zero IP addresses and five rule classification entries.
These entries are labels, not downloaded YARA source. The signature is valid;
validity does not mean comprehensive or recently expanded coverage.

Earlier private validation recorded generation 4. That does not establish a
public rollback, but a client retaining that watermark must reject generation 3.
Do not clear the watermark, change the trust anchor or bypass rollback checks.
A future feed publication requires source review, the authorized signing workflow
and a generation above existing approved watermarks. This review neither signs
nor publishes a feed and reads no private signing key.

## Separate updates

Engine 4.6.0 and curated YARA Forge 20261206 rules are separate fix PRs. This
provenance-only review changes no detection/enforcement behavior, installed build,
settings, incident history, appcast, website or main branch.
