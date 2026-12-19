# Compiler transaction reference before generalization

Preparation for #206 / issue #193. The draft has been refreshed from the
already-accepted `release/next` baseline, including #194's scoped clang fix and
#196's scanner fix. No pull request was merged by this refresh, and no installed
app or reference kit was changed. Generic adoption still follows #205 and its
agreed prerequisites.

## Existing clang contract retained

The scoped policy requires the exact Xcode clang executable, validated platform
identity, `com.apple.clang`, and either the expected team or the observed absent
kernel team token. A non-platform actor, missing/wrong signing ID, wrong/empty
team or another compiler path does not qualify. The paths must be canonical,
same-directory CMake target outputs with the expected source suffix and exactly
eight lowercase hexadecimal nonce characters.

The handler additionally requires a regular-file rename and recent CREATE
attribution for the exact source, PID and pid-version. It captures that evidence
on the callback before EXIT cleanup or delayed worker execution can remove it.
Only extension classification changes; canary and encrypted replacement
analysis remain independent. No new compiler path, signer, file suffix or
fallback validation is added here.

## Additional regression reference

A 16-row test calls the actual scoped filename/identity policy, production
creation tracker and rename classification. It separates identity/shape,
creation and regular-file facts, including explicit and absent team tokens,
wrong identity/path, missing or different creator, reused PID version, exact
10-second expiry, just-expired and future creation timestamps, non-regular
files and encrypted overwrites. An exported JSON attachment records outcomes
with native identity validation and installed prevention explicitly false.

Two mixed-stream tests additionally require:

- Forty legitimate dependency finalizations must not dilute a subsequent
  threshold-sized unmatched rename burst. Unmatched compiler-shaped names still
  produce ordinary `.d` burst evidence and a detector finding.
- A threshold-sized encrypted replacement burst must still produce encrypted
  replacement evidence and a detector finding, even with valid compiler shape
  and CREATE evidence. The existing trusted-actor response policy is unchanged;
  a detected alert is not labelled PREVENTED.

The existing Gradle rollback and Codex compression cases run separately in the
same regression class. Their narrow ownership/path predicates are not replaced
with a shared compiler exemption.

## Future adoption gates

Compare new and old matchers on these rows and the exact #193 build fixture.
Keep process-instance identity, exact temporary/final relationship, file types,
creation age and replacement evidence explicit. A boolean classification result
must not become reusable global trust for another event or path. Review each
intentional difference before changing reference expectations.

The receipt uses supplied synthetic identity and replacement facts; it is not
native certificate validation, entropy measurement, a whole-ES-handler replay,
a real CMake build, durable incident evidence or installed T1486 prevention.
Full exact-head CI and installed performance/protection checks remain required
before generic adoption or closing #193.

## Local validation

Xcode passed **46 tests, zero failures** across `RansomwareAtomicRenameTests`
(39) and `RecentCreationIndexTests` (7). The exported native reference was
checked for 16 unique cases, three routine classifications and retained
encrypted replacement classification despite valid transaction evidence.
Existing Gradle/Codex and ransomware-positive regressions ran in the same class.
Results, logs and the native attachment are retained locally under
`/Volumes/Lacie/AI-Scratch/codex/Nick-PR06-Compiler.0N2dsve7`.
No new production gap was found in this scoped review; no exemption was
broadened. Full exact-head CI and installed generic-adoption gates are pending.
