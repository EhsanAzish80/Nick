# Issue #161: protected-alert notification preferences

Separate `fix/issue-161-scoped-notification-preferences` PR into `fix/release-5.1.7`. No main merge or release. This fixes the preference/UI mismatch without granting credential access or changing Endpoint Security decisions.

## Confirmed cause

Protected evidence bypasses generic suppression, trust downgrades and learning. The previous UI could nevertheless offer behavior trust and save a signed-process rule that ingest would never honor. Saving that rule also requires the approved authorization to reach the separate privileged settings write. The legacy title/reason fingerprint does not bind a target or operation and must not acquire protected-suppression authority.

## Behavior and boundaries

- Keep all legacy protected guards. Old path, rule-name, process-name and signed-process rules do not gain protected power. No actors added to built-in trust.
- Add a distinct versioned `protectedNotificationContext`, hashing the exact actor identity/executable/arguments, rule, file target, all signal metadata, title, severity and score. Signal UUIDs/timestamps/PIDs are not the context; changing a target, operation, stronger evidence or material metadata invalidates the preference. Paths are exact, not prefix matches.
- Initially eligible only for `mass_file_rename` alert-only observations and `credential_store_access` / `keychain_secret_read` observations with explicit read operation, file/store and delivery context. The sensor adds `credentialOperation` from the already-captured AUTH_OPEN write flag for audit; it does not change authorization or subscription behavior. Older/command-only evidence without that read context is ineligible. All contributing actors must share one identity and pass exact Developer ID/Apple identity validation. Responsible-app names are not actor trust. Missing context, unsigned/ad-hoc identities, critical findings, deny/kill/quarantine evidence, hashes, other rules and mixed unsupported evidence are ineligible.
- Authenticate the review and privileged settings write. Preferences last at most seven days, can be deleted, and never alter a kernel decision, enforcement allowlist, trust policy or threat verdict.
- Retain protected incidents, evidence, severity, occurrence counts and durability outcomes. Matching repeats remain visible as reviewed history with no new notification/refresh. A persisted review marker prevents quieting from surviving expiry, deletion, identity validation failure or changed context as an indefinite review.
- Label the action “Quiet matching notifications”, explain protection/audit retention, and make unavailable protected actions explicit. Do not offer the ineffective generic 24-hour/actor-trust actions on protected findings. Settings distinguishes notification-only preferences from general suppressions.
- Reuse approval only inside the authenticated action for its incident and settings mutations, then clear both authorization slots. Do not silently claim an exception was applied when identity/context validation fails.

## Validation

- [x] Full Xcode UI run: 1,131 passed, zero failures/skips, including the initial ten focused regressions. Eleven existing runtime warnings remain. This run preceded the final authorization forwarding and scope-review changes.
- [x] Subsequent Xcode focused run: 15 passed, zero failures/skips/runtime warnings, including privileged settings authorization, saved marker reload, expiry/revocation, altered target/actor/rule/operation, mixed/blocked evidence, legacy coding and audit/count retention.
- [x] Final scope rerun: 15 passed, zero failures/skips/runtime warnings after score binding, future-created preference rejection and renewal deduplication.
- [x] Final full Xcode UI run after explicit read-operation evidence and approval-race guards: **1,138 passed**, zero failures/skips, including all 17 issue-specific regressions; the same 11 existing runtime warnings remain.
- [ ] Current-head CI.
- [ ] Installed combined private candidate: authenticated preference creation/removal, durable restore, exact repeat versus changed/blocked finding, Notification Center behavior.

The legacy-rule regression reproduces the reported mismatch while asserting that legacy rules remain powerless over protected evidence. This is a notification preference for eligible observations, not a blanket fix for all reported false-positive actors or all protected rule classes. Existing individual false-positive investigations remain separate. No reporter data or new testing requested.

Evidence stays local under ignored `build/IssueValidation/161/`; no private diagnostic link is included here.
