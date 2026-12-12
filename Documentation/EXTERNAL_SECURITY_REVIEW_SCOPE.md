# External Security Review Scope for Nick release candidates

This package defines the independent review boundary. It identifies privileged
surfaces and required evidence without publishing known exploit details,
credentials, production keys, private incident data, or unresolved findings.
Findings must be reported through the private process in `SECURITY.md`.

## Review objective

Determine whether an untrusted local process, malicious file, compromised user
process or crafted event can misuse Nick's privileges, hide protected evidence,
cross a trust boundary, or cause unsafe remediation. Confirm that optional
local learning cannot affect protected detections or privileged actions.

## In-scope trust boundaries

1. **App ↔ Endpoint Security extension XPC**
   - Listener-side exact code-signing requirement, PID/audit-token binding and process-lifetime checks.
   - Per-action Authorization Services rights and lifetime of authorization
     forms/references.
   - Root-owned settings, incident/evidence, FIM and health data.
   - Mixed-version request behavior and replay/substitution resistance.
2. **Endpoint Security authorization and notification paths**
   - Deadline handling, fail-open/fail-closed decisions, path canonicalization,
     rename destinations, read-only-volume mutes and queue overload behavior.
   - Signing identity validation from audit tokens, Team ID/signing identifier,
     cdhash caching, interpreter exclusions and fake-identity resistance.
3. **Quarantine and restore**
   - Scan-to-move identity, descriptor-based operations, symlink/path races,
     ownership and mode restoration, old-record compatibility and rollback.
4. **Tamper protection and uninstall**
   - Nick/Sparkle/Apple-installer maintenance identities, real Trash locations,
     protected write/create/remove/rename operations and documented uninstall.
5. **Evidence and verdict lifecycle**
   - Protected-tier invariants, deduplication/coalescing, suppression boundaries,
     retention/eviction, tombstones, authenticated verdict actors and atomic
     persistence.
6. **Network extension and update supply chain**
   - Observation versus enforcement boundaries, signed-rule validation, downgrade behavior,
     Sparkle EdDSA verification, installer identity, notarization and appcast
     parsing/transport.
7. **Local explanation and verdict learning**
   - Untrusted-string delimiting, output isolation from decisions, validated
     actor identity, root-controlled enablement, two-incident activation,
     expiration/caps and review-tier-only influence.
8. **Protected evidence lifecycle**
   - Review deletion authorization and the invariants governing recurrence,
     retention, coalescing, prior evidence and dismissal history. The private
     review packet contains the concrete write-path table and proposed policy.

## Primary code map

Reviewers receive the exact candidate commit and should trace, at minimum:

- `NickExtension/` — Endpoint Security client, XPC listener/service, protected
  storage, quarantine, FIM, tamper and scanner paths.
- `NickNetFilter/` — Network Extension provider, rule validation and events.
- `Nick/Core/ThreatCorrelator/` — evidence correlation, incident lifecycle,
  suppression, root-store client and verdict learning.
- `Nick/Models/` — shared app-side evidence, process, health and UI models.
- `Nick/Core/Services/` — system-extension activation, health and XPC client.
- `Nick/Core/BehavioralScorer/` — deterministic scoring boundary, explanation
  prompts and user-facing alert construction.
- `Shared/` — cross-target enforcement policy, especially
  `Shared/ExecutionTrustPolicy.swift`, `Shared/TamperProtectionPolicy.swift`,
  `Shared/YARAVerdictPolicy.swift`, `Shared/RansomwareNotePolicy.swift`,
  `Shared/NetworkProtectionPolicy.swift` and `Shared/BundledHashCatalog.swift`.
- `Nick/Core/YARAEngine/` and `Rules/` — parser/engine boundary and confidence
  metadata; use safe fixtures only.
- `Nick/App/`, settings and extension-management code — authorization requests,
  health presentation, verdict actions and mixed-version errors.
- `NickUninstaller/` — documented removal flow and privileged-component cleanup.
- `Packaging/`, `.github/workflows/` and dependency manifests — build, signing,
  notarization, appcast and supply-chain controls.

The final handoff must list the exact files and commit actually reviewed. If a
path moved, reviewers should follow repository references rather than assume a
similar name is equivalent.

## Required adversarial cases

- Same-team wrong identifier and self-signed fake-Team-ID XPC callers.
- Never-authorized, expired, replayed and wrong-right authorization forms.
- File replacement between detection, verdict, quarantine and restore.
- Symlinks and rename/copy/link destinations crossing protected boundaries.
- UserDefaults/settings-file tampering and mixed app/extension versions.
- Event bursts, deadline pressure and retention flooding around a red incident.
- Malformed YARA, network-rule, appcast, incident and explanation inputs.
- Crafted actor names, paths and prompt-like strings that try to influence an
  explanation or learned decision.

No test may use live malware, real credentials or irreversible changes. Run
destructive fixtures only in an isolated test environment with a documented
rollback.

## Evidence supplied

- Architecture and data-flow documents matched to the candidate commit.
- Entitlements, Info.plists, signing requirements and authorization-right
  definitions for every shipping target.
- Focused unit/adversarial results, full CI, benign executable corpus (cap 120k, with the exact selected-file count)
  report, physical-Mac checklist, latency/event-loss/resource measurements,
  SBOM and dependency/provenance manifests.
- Signed/notarized candidate checksums and expected verification output.
- Private known-issues and earlier review notes shared through an agreed secure
  channel, not committed to the public repository.

## Deliverable and severity handling

The reviewer provides a private report with reproduction conditions, affected
boundary, impact, severity rationale and remediation guidance. Critical/high
findings block the reviewed release. Medium findings are fixed or explicitly accepted by Ehsan
with compensating controls and a target release. Public disclosure happens only
after affected users have an update and a coordinated disclosure date exists.

## Preparing a source-only preview

`Scripts/prepare_security_review.py` exports the exact committed Git tree and
validates `Documentation/Review/security-review-boundaries.json` against it.
It does not copy untracked evidence, inspect live stores, execute exported source,
contact a reviewer or authorize a handoff. Tracked source still needs maintainer
sensitive-data review; filename guards do not establish the absence of secrets.

Use a full commit ID and a fresh directory on mounted LaCie scratch:

```sh
python3 -B Scripts/prepare_security_review.py --commit FULL_COMMIT_ID --output /Volumes/Lacie/AI-Scratch/codex/UNIQUE_TASK/source-preview
python3 -B Scripts/prepare_security_review.py --commit FULL_COMMIT_ID --verify /Volumes/Lacie/AI-Scratch/codex/UNIQUE_TASK/source-preview
```

Export and verification ignore local Git replacement refs, so a development
replacement cannot substitute a different tree under the pinned commit identity.
Verification compares every file with the independently selected commit, rejects
extra files and altered instructions, and keeps readiness/approval flags false.
Exports omit Git metadata and executable permissions. Historical fixture tests
may require a real checkout of that commit; this is an inspection copy, not a
build or installed-test result. The map identifies questions and regression
entry points; their presence is not proof the boundary is safe or fully tested.

Before an actual handoff, separately assemble signed candidate/package/dSYM and
entitlement evidence, exact-head installed/protection/performance results, and a
private known-findings index. A maintainer must review sensitive data and select
and authorize the reviewer and transfer. Only a reviewer-authored report and
independent retest can establish external review completion. No current preview
satisfies those pending gates.
