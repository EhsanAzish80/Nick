# Establish the candidate performance baseline and regression gate

Step 01 of the [engineering plan](../2026-12-10-efficiency-and-trust-plan.md). Proposed acceptance record for the integration candidate.

## Acceptance

- [ ] A matching passing record is accepted. Over-budget, missing, stale, wrong-build and interrupted records cannot pass.
- [ ] A generator missing its target rate and a mount missing its recovery window are identifiable in the verdict. Required prevention, observation and benign outcomes are checked separately.
- [ ] Attach redacted Studio reference data, fixture versions and the budget manifest. A performance failure on the reference build remains visible for the next PR to address.

## Evidence and rollback

Record exact-head CI, evaluator tests and the installed record. Keep raw machine evidence private. Revert the runner or evaluator independently if their own measurements prove unreliable. Related issue #122.
