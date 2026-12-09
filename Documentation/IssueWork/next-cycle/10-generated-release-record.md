# Generate the release evidence record

Release tooling track. Start after private-cycle closeout, alongside 09 and the extension work. Consume the published 01 schema when available. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Make the release record reproducible from the artifacts that are actually tested and signed. The maintainer supplies the change summary, known limits and release decision.

## Implementation

1. Reuse the existing packaging and verification outputs. Key the record to the commit, build number and final stapled package SHA-256. Associate the app and extension symbols by UUID.
2. Collect notarization and stapling receipts, Gatekeeper assessment, exact-head CI results, Xcode totals including skips, and installed protection and performance scorecards. Validate the build and artifact identity wherever evidence is joined.
3. Generate a deterministic private manifest and a public Markdown summary with an explicit field allowlist. Keep publication and distribution as separately authorized release steps.

## Acceptance

- [ ] Two runs over the same archived candidate and inputs produce identical records.
- [ ] Missing evidence, mismatched hashes or a CI run from another commit mark the record incomplete and block sign-off.
- [ ] The public summary omits private paths, machine identifiers, raw incidents, credentials and distribution links for private builds.
- [ ] Offline fixture tests cover a complete record and each failure case. CI passes on the proposed head.

## Evidence and rollback

Attach a sanitized sample, its input inventory and the result for a deliberately mismatched fixture. If a generated record is wrong, retain its source receipts and use the documented manual verification process until the generator passes.
