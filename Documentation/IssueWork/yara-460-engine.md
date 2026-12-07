# Pinned YARA 4.6.0 engine update

The previous native library was 4.5.5. This update uses upstream release 4.6.0,
commit `6d47342e825e59f5d8f20874d0778332bcec83a6` (verified signature reported by
GitHub). The pinned source archive SHA-256 and universal binary checksum are in
`Nick/Core/YARAEngine/Vendor/YARA_VERSION.txt`; the complete source build recipe
is `Scripts/build-vendored-libyara.sh`.

Both arm64 and x86_64 retain macOS 14 deployment compatibility, CommonCrypto
hash functions, Mach-O support, the existing standard modules, and disabled
process scanning. No OpenSSL dependency, new trust exemption, detection-policy
change, installed replacement or live feed publication is introduced.

The rule-validation binding remains yara-python 4.5.4, but its bundled old
libyara is not compiled. `Scripts/install-yara-validation.py` checksums that
source distribution, replaces its headers, and links Nick's exact static library.
It queries the linked `yr_get_version` and checks the binding header version.
The rule gate rejects a version mismatch. CI uses this same installation path;
changes to either build/validation recipe require the full corpus gate.

Mac Studio Xcode validation: all 1,268 tests passed, zero failures, skips or
runtime warnings, including the linked-version and native module regressions.
All existing 80 rules linted successfully using the matched 4.6.0 binding.
Source builds and their logs are retained on LaCie. Test receipts are retained
under the linked, ignored `build/IssueValidation/yara-460-20261207/` path.

This is functional evidence, not a new installed or performance validation.
Internal free space fell below the 50 GiB resource-test floor after the run;
macOS reported approximately 8 GiB of swap in use. Further heavy local checks
are paused; full benign-corpus and shipping-product gates remain required in CI.
The existing archives/evidence were hash-verified on LaCie with original paths
retained as links; no evidence, package or dSYM was discarded.
