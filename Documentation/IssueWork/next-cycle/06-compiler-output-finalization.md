# Recognize verified compiler output finalization

> Current status (13 December 2026): Work in progress; merge and release acceptance remain incomplete. The checklist below is the retained design/evidence record.

After updater staging in 05. Use the integrated clang fix from the private cycle as the reference. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Recognize a verified compiler finalizing its own dependency output during an ordinary build. The installed CMake/clang case in #193 and the focused change in #194 are the reference for this generalization.

## Implementation

1. Record the verified compiler identity and the relationship between the temporary file and final dependency file for the CMake fixture. Include the observed case where Endpoint Security supplied no team ID.
2. Match the specific output transaction using verified identity and source/destination evidence. Keep the existing decision when the required identity or transaction evidence is unavailable.
3. Replay the existing Gradle class-file and Codex session-compression fixtures separately. Keep their narrow paths unless equivalence can be demonstrated.

## Acceptance

- [ ] The same CMake build completes at its expected workload and produces no new mass-rename alert for the compiler’s own finalization.
- [ ] Wrong actor, unrelated destination and mass renames of existing documents retain their expected findings and enforcement. Include both verified fallback identity and unresolved identity cases.
- [ ] Rename and atomic-save tests, the full Xcode suite and the synthetic T1486 prevention row pass on the tested revision.

## Evidence and rollback

Attach the redacted old/new fixture decisions, build identity and installed result. Reverting this generalization should restore the scoped clang behavior already verified in #194.

## Independent reference preparation

See the [compiler transaction reference](06-compiler-reference-contract.md).
The draft uses the accepted clang baseline and adds identity/create/expiry and
mixed-stream ransomware regressions without broadening compiler exceptions.
