# Issue #156: Gradle incremental class rollback

## Reproduction and cause

An offline disposable Java project on the Mac Studio used the existing Gradle 8.13 distribution and JDK 17, with one worker and bounded JVM memory. An initial compile generated 16 class files. A deliberately failed incremental compile stashed all 16 as `build/tmp/compileJava/compileTransaction/stash-dir/ModelN.class.uniqueId<number>`, then restored them into `build/classes/java/main/example/ModelN.class`. All before/after SHA-256 hashes matched. The failure log names Gradle's CompileTransaction rollback; no user project was built or modified.

The supplied Android report has the corresponding `compileDebugJavaWithJavac` stash and `intermediates/javac/debug/compileDebugJavaWithJavac/classes/...` output paths. Previously the classifier treated the transaction suffix as the original file extension and reported `.class` as newly introduced. The new positive Xcode regression fails on unchanged production source with this exact classification.

## Scoped change

Recognize restoration of the identical `.class` basename after removing exactly one numeric `.uniqueIdN` suffix, only between the paired transaction stash and output tree of the same build root and matching compile task. Cover Android javac outputs and the locally reproduced Java main/test outputs. Noncanonical paths, wrong roots/tasks/names, arbitrary Java renames and renamed documents stay outside the exception. The ordinary path costs only the existing extension checks; transaction parsing runs only for a `.class` destination with a `.class.uniqueId` source name.

This changes extension-change classification, not trust or enforcement. No actor, team, ChatGPT attribution, Java executable, build directory or `.class` suffix is generally trusted. The rename is still recorded and reaches the ransomware evaluator, canary checks and destination signature scanning. Encrypted replacement evidence still overrides the filename classification; eight such replacements remain a burst.

## Validation

- [x] Actual disposable Gradle rollback: 16 stash entries observed; 16 before/after class hashes identical; expected failed compile exit 1.
- [x] Xcode unchanged-code baseline: 31 passed, one expected Gradle classification failure; no skips/runtime warnings.
- [x] Xcode fixed-code run: all 32 rename tests passed; zero failures/skips/runtime warnings.
- [x] Negative coverage: wrong build root, task/variant, filename, missing/nonnumeric suffix, unrelated directory, arbitrary input and appended `.locked`.
- [x] Content-evidence override retains eight encrypted replacements.
- [ ] Current-head CI and combined suite.
- [ ] Installed combined candidate: repeat the disposable compile/rollback and compare new finding IDs and counts.

Full local fixture logs, hash inventory and both xcresults: ignored `build/IssueValidation/156-gradle/`. Keep #156 open until installed coverage. No merge, public release or appcast/website update.

## Independent CI prerequisite

The initial #166 CI run passed the Gradle regressions but failed the existing live external-form rejection assertion, whose log did not record whether Nick's installed authorization policy existed. Validation-only PR #167 checks that production prerequisite before the live assertion: missing policy is explicitly skipped; a weaker/unexpected installed policy fails. On the Mac Studio all 25 focused authorization tests passed with no skips. #166 carries that test-only prerequisite as a separate commit while retaining the release integration base, so the configured CI workflow runs the combination without merging either PR. No Gradle behavior or production authorization code changes in this follow-up. The local combined 5121 source independently passed all 1,144 Xcode tests without skips.
