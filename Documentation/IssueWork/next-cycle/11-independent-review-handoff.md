# Prepare the independent security review handoff

> Current status (13 December 2026): Work in progress; merge and release acceptance remain incomplete. The checklist below is the retained design/evidence record.

Prepare the reviewer scope after the 03–07 identity, ownership and storage boundaries settle. Pin the evidence to the candidate for review. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Prepare an independent reviewer to assess the exact signed candidate and its privileged boundaries. The deliverable in this PR is the review handoff. Independent sign-off requires a reviewer-authored report and retest evidence.

## Implementation

1. Update `Documentation/EXTERNAL_SECURITY_REVIEW_SCOPE.md` after the identity, ownership and persistence changes settle. Pin the reviewed commit and build and map the app, extensions, XPC, storage, remediation and update boundaries to source.
2. Assemble a private evidence index covering entitlements, signing requirements, package and symbol identifiers, prior assessments, protection tests and known limitations. Put only the shareable scope and process in the repository.
3. Assign owners for findings, remediation and retest. Document the authorized disclosure channel and severity criteria. Ehsan selects the reviewer and authorizes the handoff.

## Acceptance

- [ ] Another person can identify the exact candidate, verify its artifacts and locate the evidence for every in-scope boundary.
- [ ] The packet identifies exclusions, unresolved questions, private reporting instructions and release-blocking severity criteria.
- [ ] The maintainer reviews the packet for sensitive data and records readiness to hand it over.
- [ ] Track the external report, remediation, independent retest of blockers and residual-risk decisions as a separate milestone.

## Evidence and rollback

Attach the shareable scope revision and verification checklist. Keep sensitive findings in the private reporting channel. If the reviewed source or package changes, supersede the old manifest and ask the reviewer to confirm which areas require retesting.
