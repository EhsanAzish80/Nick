# Updater boundary reference before generalization

Preparation for #205 / issue #130 against `29f0ed2`. No production matcher,
subscription, AUTH response, trust validator, suppression or stored incident is
changed. Generic ownership adoption remains after the agreed 03/04 prerequisites.

## Versioned reference

`Scripts/fixtures/updater-ownership-reference.json` contains 38 synthetic rows:

| Existing family | Rows | Effective exceptions |
| --- | ---: | ---: |
| WhatsApp staged model resources | 12 | 2 |
| WhatsApp in-place model resource finalization | 12 | 1 |
| OpenAI Sparkle (ChatGPT/Codex) | 14 | 3 |

The fixtures include the reported staged framework model shape, direct app
resources, both OpenAI target apps and the Autoupdate/Updater helper roles.
Negative rows cover missing or wrong validated teams, missing actor/updater
validation, cross-user and cross-transaction staged moves, cross-directory
moves, wrong helper roles, cross-target app moves, unrelated document paths,
neighboring path prefixes, lexical traversal outside a bundle and encrypted
output names for the model-resource exception.

The Xcode matrix calls the existing pure matchers. It records their candidate
result separately from the effective exception. OpenAI's existing handler also
requires `DeveloperIDTrustValidator.isValidated(processPath)` after the matcher:
a correct path/team shape with failed validation is a candidate, **not** an
exception. The fixture makes that distinction explicit. Validation booleans and
validated teams are supplied synthetic facts here; these tests do not exercise
Security framework certificate checks or prove that a claimed team is trusted.

The test requires exactly the reviewed row-ID inventory with no duplicates,
missing or extra rows, checks each declared outcome, and attaches a JSON receipt
containing observed outcomes, the fixture SHA-256 and its declared baseline.
The receipt explicitly marks native signature validation, installed replay and
protection gate pass as false. It contains only synthetic paths/identities.

## What the reference does not prove

An exception=false row means the event continues to existing rename analysis;
it does not mean Nick necessarily detects or denies that individual rename.
This matrix is not a whole-handler replay, does not check durable findings,
mode-dependent AUTH decisions or notification delivery, and does not establish
that an actual update transaction completed successfully.

The existing handler performs cache invalidation and other observation work
before these rename exceptions. A future refactor must preserve that ordering,
not turn this narrow exception into an early return from the entire event.
T1486 protection and the other ransomware/atomic-rename regressions remain
required independently.

## Next implementation boundary

1. Retain this reference while adding the proposed generic matcher separately.
Compare both outcomes on the same rows and declare each intended difference in
review; do not edit golden expectations merely to make the new matcher pass.
2. Keep owner verification, actor/helper verification, user, target bundle and
staging transaction explicit. Same team alone does not establish a transaction.
Retain narrow mappings where ownership cannot be established.
3. Add real symlink/alias and interrupted-update fixtures on disposable test
bundles, exact handler/durable-evidence comparisons, real signature validation,
full Xcode/CI and installed synthetic T1486 evidence before adopting the generic
matcher. These are pending, not covered by the lexical path fixtures above.
4. If equivalence or protection fails, retain the current narrow matcher and the
failing fixture. No installed history needs rewriting to roll back this work.

## Local validation

Xcode's `RansomwareAtomicRenameTests` passed **34 tests, zero failures**, including
the 38-row reference and the existing encrypted-write/rename positive cases.
The exported native JSON attachment was checked independently for exactly 38
unique observed row IDs and six effective exceptions. Result bundle, build log
and attachment are retained under
`/Volumes/Lacie/AI-Scratch/codex/Nick-PR05-Updater.tdkXlNV8`.
This is a unit/policy result, not installed T1486 prevention or real-update
validation. Exact-head CI and all generic-policy adoption gates remain separate.
