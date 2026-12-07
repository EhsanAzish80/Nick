# Curated detection refresh — 2026-12-07

Scope: YARA Forge 20261206 core and extended packages, SHA-256 pinned in
Rules/families/PROVENANCE.json. Family rules increase from 57 to 62; total
bundled rules increase from 80 to 85. All previous family IDs remain.

Review excluded two generic LIGHTSPY JSON patterns. Three newly selected
binary rules require a Mach-O magic around the entire original condition.
NOKNOK stage-one's broad URL alternative is behavior/MEDIUM, not a signature.
No malware executables were downloaded or executed. Attribution and licenses
are retained. Trust policy, enforcement settings and incident history are unchanged.

Validation: all 85 rules compile/lint under the vendored 4.6.0 engine. In-memory
format, benign JSON and review-only checks pass. Xcode ran all 23 YARA integration
tests on the Mac Studio at 14:40 Istanbul time, with zero failures, skips or
runtime warnings. This includes both December regressions and the existing
archive, mixed-payload, timeout, module and file/memory consistency coverage.
The local built-product gate scanned 33 executables with zero matches.

The receipt and tested products (including dSYMs) were copied and hash-verified
as 392 files under `build/IssueValidation/yara-family-20261206` (the preserved
LaCie-backed evidence link). No cache/archive deletion was needed for these
small tests. The 50 GiB floor continues to apply to large workload tests; none
ran here. CI must pass its independent corpus and shipping-product gates.

SonarCloud's importer path finding was addressed with allowlisted tag/package
validation, fixed asset filenames, symlink/containment checks and bounded local
reads. Both pinned packages verified; invalid tag/path calls fail before I/O.
SonarCloud subsequently passed on commit 63b7f7c.

No installed build, public feed, main branch, appcast or website is changed.

## Classification preservation follow-up

A metadata comparison found two upstream quality-score promotions: Genieo and
Evilosx would change from behavior/MEDIUM to signature/HIGH without condition
changes. Keep both review-only, matching the existing release. All 57 prior
rule bodies, classes and severities are now identical to the parent engine PR.
All 85 detection bodies are identical to CI runtime commit 63b7f7c; only these
two classifications return to the previous release's behavior/MEDIUM. Therefore
the earlier CI signature scan is conservative for this final set (the final
signature set is a subset); the product gate checks every class regardless.

After this metadata correction Xcode reran the entire 23-test YARA class at
14:57 Istanbul time: zero failures. Compilation/lint and metadata comparisons
also pass. The prior receipt is retained alongside the final receipt.
