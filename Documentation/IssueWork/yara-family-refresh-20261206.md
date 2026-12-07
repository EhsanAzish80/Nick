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
format, benign JSON and review-only checks pass. Native integration regressions
are added. Their Xcode run is pending: local disk headroom is below the existing
50 GiB floor. The engine-only parent passed all 1,268 Xcode tests. CI must also
pass the complete benign corpus and built-product zero-match gate before integration.

No installed build, public feed, main branch, appcast or website is changed.
