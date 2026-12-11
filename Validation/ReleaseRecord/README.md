# Synthetic record examples

These files demonstrate PR 210's public allowlist and incomplete-record behavior. Build 9999, version 9.9.9,
the repeated `a` commit and all producer results are explicitly synthetic. No app or installer was released.

- `SYNTHETIC-PUBLIC.json` / `.md`: structurally complete fixture inputs, with private fields omitted.
- `SYNTHETIC-INCOMPLETE.json`: the same fixture without its Xcode receipt; completeness is false.
- `INPUT-INVENTORY.json`: receipt roles and SHA-256 of the executable fixture sources that generate the inputs.

The fixture source creates temporary synthetic receipts and native command responses for offline tests.
Raw private fixtures are not committed. `test_generate_release_record.py` checks public privacy/determinism;
`test_native_release_evidence.py` exercises the packaging-producer-to-finalizer path and rejection cases.
The latter includes a deliberate dSYM UUID mismatch, wrong notarization hash, changed source and changed
xcresult contents. A real new candidate packaging run remains pending explicit authorization.

Complete generated data still requires maintainer review and the existing final Terminal verification.
The generator never grants publication authorization.
