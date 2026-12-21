# Nick 5.2.1 (build 5164) — clearer network observations

## Fixed

- Show recorded app names and destinations in network explanations, including Simple mode and older retained socket observations.
- Treat a numeric socket endpoint alone as informational activity. Nick cannot infer whether an app used DNS from a socket address.
- Keep independent known-dangerous destination, phishing, reverse-shell and elevated network findings actionable. No detection or blocking exceptions were added for named apps.
- Preserve original technical evidence, timestamps and review decisions when rendering clearer Simple-mode text.

## Validation and limits

The exact 5164 package is Developer ID signed, Apple-notarized, stapled and
Sparkle-verified with the existing update key. Its exact source commit passed
CI. The Simple-mode correction passed 93 focused local tests. Later test-only
fixture sanitization passed 214 local tests and CI without changing shipped
application code or weakening scanning.

The installed 5164 health snapshot passed against the shipped freshness policy: both extensions were active, the Endpoint Security PID was stable over the short window, and reported AUTH/deadline counters were zero. The original collector's 30-second Endpoint Security limit was corrected to the shipped 75-second limit using the saved evidence, without a rerun. This is a short snapshot, not a soak.

The user confirmed that Simple mode correctly shows the app names, destinations and neutral wording for existing network records on the installed 5164 package. Original history and technical evidence were preserved. This was a focused visual check, not an independent detection benchmark.

This maintenance update makes no new malware-effectiveness, performance,
full-day resource or Backblaze workload claim. The five deferred protection and
remediation PRs remain excluded. Prior validation limits continue to apply.

macOS 26 or later. Universal Apple silicon and Intel installer.
