# Family signatures

Third-party YARA rules for specific macOS malware families and cross-platform
implants. They carry `class = "signature"` (or `"behavior"` for lower-quality
rules), so Nick reports a match as a threat in every location.

- **Source:** [YARA Forge](https://github.com/YARAHQ/yara-forge) release packages
  (core + extended), which aggregate vetted public repositories.
- **Selection:** `Scripts/import_family_rules.py` keeps macOS / Mach-O and
  cross-platform implant rules whose source repository license permits
  redistribution (DRL 1.1, BSD-2-Clause, Apache-2.0, MIT, GPL-3.0). Hack tools,
  RMM software, exploits, and "suspicious"-only rules are excluded.
- **Licenses:** one text per source in `LICENSES/`. Rule `author`, `reference`,
  `source`, and `license` metadata are preserved, and Nick shows the rule author
  with every match, as the Detection Rule License requires.

## Updating

```sh
python3 -m venv .ci-venv
.ci-venv/bin/python -m pip install "setuptools==80.9.0" "wheel==0.45.1"
.ci-venv/bin/python Scripts/install-yara-validation.py
.ci-venv/bin/python Scripts/import_family_rules.py <yara-forge-release-tag>
.ci-venv/bin/python Scripts/rules_gate.py lint
.ci-venv/bin/python Scripts/rules_gate.py fp          # on a clean Mac; CI runs it too
```

Review the diff before committing. A `signature` rule that matches anything in
the benign corpus must be fixed, demoted to `behavior`, or dropped.

## December 2026 review

Pinned release: **20261206**, with asset SHA-256 values, rule IDs and source
licenses recorded in `PROVENANCE.json`. The curated set contains 62 family
rules (85 total including Nick's community rules); all prior 57 family IDs remain.
Two generic LIGHTSPY JSON patterns were excluded. Three newly selected binary
patterns require a Mach-O header for the entire condition. NOKNOK stage-one's
broad URL alternative remains review-only behavior, never a signature verdict.
Existing Genieo and Evilosx observation classifications remain unchanged despite
upstream quality-score increases. This is a curated refresh, not the complete upstream feed or a claim of universal
malware coverage. Native fixtures contain inert bytes and are never executed.
