# Generate the release evidence record

Step 10 of the [engineering plan](../2026-12-10-efficiency-and-trust-plan.md). Proposed acceptance record for the integration candidate.

## Acceptance

- [ ] Two runs over the same archived candidate and inputs produce identical records.
- [ ] Missing evidence, mismatched hashes or a CI run from another commit mark the record incomplete and block sign-off.
- [ ] The public summary omits private paths, machine identifiers, raw incidents, credentials and distribution links for private builds.
- [ ] Offline fixture tests cover a complete record and each failure case. CI passes on the proposed head.

## Evidence and rollback

Attach a sanitized sample, its input inventory and the result for a deliberately mismatched fixture. If a generated record is wrong, retain its source receipts and use the documented manual verification process until the generator passes.
