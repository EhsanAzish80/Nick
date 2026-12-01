# Issue #130: WhatsApp updater resource renames

Related: #130. Coverage and investigation checkpoint, not a new runtime fix. Keep the original issue open for a real updater transition on the combined private build.

## Current evidence

Current source already recognizes the report's nested `SharedModules.framework/Versions/A/Resources/BizModel.momd/.BC.T_*` to `.mom` finalization in a Sparkle installation slot. EventHandler requires kernel Apple-platform ditto and `validatedDistributionTeam` for the staged app. The exported alert provides actor/responsible identities but not the staged bundle validation result at that instant. A bundle still being copied may not pass validation; that is a hypothesis, not a demonstrated cause. Do not bypass signature validation based on process names or paths.

This PR adds the exact sanitized nested framework shape and negative tests, with no runtime exemption or trust-policy change. It cannot prove a historical update was safe or that a partial bundle was validated. The separate own-cookie issue #129 and sync issue #131 remain separate.

## Validation

- [x] Xcode UI: 24 RansomwareAtomicRenameTests passed, zero failures/skips/warnings (2026-11-27 14:16 local).
- [x] Exact staged framework shape accepted with validated team; missing/wrong validation, non-Apple actor, different slot, staging name, directory markers and malicious suffix rejected.
- [ ] Fresh PR CI passes.
- [ ] Capture a real benign updater transition on the combined private build; no forced app update or modification of installed WhatsApp performed here.

Full xcresult and hashes: ignored `build/IssueValidation/130/`. No main merge or public release.

## 2026-12-01 diagnostic follow-up

The installed 5120 capture advanced the resolved WhatsApp updater incident from 245 to 280 occurrences. Validation of the completed staged bundle afterwards cannot establish what the validator returned while extraction was in progress. The historical cause remains unproven; neither a certificate-policy change nor a path/name-based fallback is justified.

The next private candidate exports `updaterRenameDiagnostics`: four saturating aggregate counters (`shapeMismatch`, `validationUnavailable`, `wrongTeam`, `matched`). They cover Apple-platform ditto renames under a WhatsApp bundle, use the existing staged-resource matcher and existing distribution validator, and retain no paths, process IDs or per-event history. Missing validation is deliberately not called a certificate or copy-timing failure. The counters use the existing health publication, with no separate writer or reader-thread work. The boolean exemption is unchanged, including its signature requirement. The installed-parent fallback is also unchanged.

- [x] Xcode UI: 31 rename tests passed, zero failures/skips/runtime warnings on Dec 1, including decision equivalence, each rejection reason and fixed-size aggregate output.
- [ ] Fresh PR CI.
- [ ] Real updater transition on the combined private candidate, correlated with counter deltas and alert time.
- [ ] Attribute the failing stage before any further runtime exception.

Evidence: ignored `build/IssueValidation/130-diagnostics/`. This follow-up is diagnostic preparation, not a claim that #130 is fixed. No release or merge.
