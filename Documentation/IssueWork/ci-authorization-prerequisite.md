# CI prerequisite for the live authorization negative test

PR #166's initial CI failed in the existing `test_neverAuthorizedExternalFormIsRefusedByProductionVerifier`; the Gradle regressions passed. The full local candidate suite had passed the same negative test. The CI log did not record the installed authorization-rule definition, so its precise system-policy state is unknown.

Production `ESXPCServer.hasProtectionAuthorization` first installs/verifies the expected non-shared authentication rule before invoking the external-form verifier. The standalone XCTest invoked the latter directly without checking that prerequisite, which can test a host's fallback policy for an unknown right instead of Nick's installed policy.

The test now reads the definition without changing it. If missing, it explicitly skips this installed-service integration check, with the OS status in the reason. If present but weaker/unexpected, it fails. With the expected definition, the original fresh external form must still be rejected. No production code, Authorization Services flags, authorizationdb writes or protection decisions change. Hermetic right-policy/malformed-form/write-authorization regressions continue to run everywhere.

Xcode UI on the Mac Studio: **25 passed, zero failures/skips/runtime warnings**, including the installed-rule negative test. CI must separately report whether its environment supplies that prerequisite. A skip is not counted as a successful live rejection.

This is a separate validation-only PR. No merge, release or rebuild of the unchanged 5121 production binaries is implied.
