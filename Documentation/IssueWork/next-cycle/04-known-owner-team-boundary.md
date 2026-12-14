# Known credential-owner team boundary

Work for #204, with #129 and #197 as context. Generic ownership adoption remains
after #203 and its accepted integration baseline. This change addresses a
specific existing identity/path mismatch without migrating consumers or adding
an identity service.

## Source finding

The existing `CredentialAccessPolicy.ownsStore` recognizes product-name profile
aliases using an exact team/bundle pair. Its final generic container,
HTTPStorages and bundle-named Application Support fallback checks only a
validated signature and a claimed bundle identifier. For a known product ID,
a different validated signer can therefore fail the alias check but still pass
the generic path check. Cryptographic validity alone does not make that signer
the known product's owner.

The regression supplies an explicitly validated unrelated signing team with
each known bundle ID across all three generic locations. These are synthetic
identity facts, not a native signing or file-access exploit reproduction.

## Focused correction

Use a single known-owner definition for the existing profile aliases and the
known container identities. Require the known product's team before either
path can qualify. Include WhatsApp's existing signer identity from its current
scoped case. Keep the existing alias paths and all correctly signed owner
outcomes unchanged. Unknown applications' generic behavior is not generalized
or claimed secure by this correction.

Expected intentional difference: a known bundle ID paired with an unrelated,
missing or mismatched team no longer qualifies for that known app's ownership
exception. It returns to existing credential classification and, where the
existing Strict AUTH conditions apply, that existing decision path. This is
not a blanket deny or a change to Strict Mode, root handling, user policy,
normal SSH commands, disclosure/notification policy or stored history.

## Account and helper boundaries remain separate

The generic `ownsStore` API has no UID or home-directory input. A path/identity
match is not proof of same-account ownership. The handler's AUTH rule consumes
actor/file UID facts separately, and its rules are not reproduced or changed
inside these tests. Do not claim that a generic matcher test proves another
user's store is protected, that an alert was delivered, or that an AUTH deny
reached the kernel.

PR #198 contains the separate observation-only Claude helper correction, with
same non-root UID, matching home/profile layout and validated containing app.
It is not in this draft's release/next baseline and is not duplicated or merged
here. A helper without responsible-app evidence therefore retains this base's
existing generic behavior until that separate correction is integrated.

## Required evidence before broader adoption

- Wrong-team, missing-team and invalid-signature counterexamples for each known
  owner, plus unchanged valid profile/container behavior and same-team helper
  behavior on synthetic inputs.
- Compare the current generic classification and the separately reviewed #198
  path after integration; explicitly review any intended change in delivery.
- Test real validated identities, exact actor/file account binding, other apps'
  stores, neighboring containers, mode-dependent AUTH outcomes and durable
  findings on installed synthetic stores before declaring the ownership work
  complete. Keep existing user history unchanged.

This work does not weaken certificate revocation/expiry, introduce new trusted
apps, authorize a helper by name, select a new suppression policy or fulfill
all #204 acceptance checks.

## Local red/green validation

The before-fix Xcode reproduction failed 36 assertions across 18 known-bundle /
generic-path combinations: wrong-team ownership was accepted and the generic
finding was absent. After the correction, the focused Xcode run passed **56
tests, zero failures** across `CredentialAccessPolicyTests`,
`CredentialStormTests` and `StrictBlockingPolicyTests`.

A separately exported native attachment verifies 25 valid owner/profile paths.
For each, the test also rejects a missing team or invalid signature. Synthetic
known-product fixtures which previously used placeholder signer strings now
supply their actual expected team facts; negative wrong-team fixtures remain
explicit rather than disappearing from the suite. Same-team helper and normal
credential/SSH regressions remain in the selected classes.

Failing and passing result bundles, logs and the exported reference are retained
locally under `/Volumes/Lacie/AI-Scratch/codex/Nick-PR04-Credentials.QfIgmRim`.
The receipt explicitly does not claim native signature verification or account
ownership. Full exact-head CI, integration with the separate #198 correction,
installed mode-specific AUTH/durable-outcome checks and generic ownership
adoption remain pending. No live credential files were opened by these tests.

## Consolidated helper observation fix — 13 December 2026

PR 198 was not superseded by the owner table alone. Its exact Claude embedded-helper, containing-app, normalized own-profile, UID/home and file-owner checks are preserved here, including negative cases. The post-response observation hook consumes 02a's prepared identity validation bit; it does not change enforcement decisions. Both the owner table guard and helper definitions are retained.

The combined extension compiled locally. Xcode executed all 45 CredentialAccessPolicyTests with zero failures and zero skips, covering both the generic known-owner boundary and the preserved Claude cases. This is focused code integration evidence, not shipped acceptance or a completed generic ownership refactor.
