#!/usr/bin/env python3
"""Export an exact committed source preview for review. Never sends or approves it."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess

GIT = "/usr/bin/git"
GIT_ENV = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1")
REPOSITORY = Path(__file__).resolve().parents[1]
SCOPE = "Documentation/Review/security-review-boundaries.json"
REQUIRED = {"xpc", "endpoint", "identity", "storage", "remediation", "network", "email", "updates", "ui"}
MAX_FILE = 8 * 1024**2
MAX_TOTAL = 64 * 1024**2
MAX_FILES = 5000
MISSING = ["Signed candidate and symbol/entitlement evidence",
           "Exact-head protection/performance and installed results", "Private known-findings index",
           "Maintainer sensitive-data review", "Reviewer selection and handoff authorization",
           "Reviewer-authored findings and independent retest"]


def commit_id(value):
    if not isinstance(value, str) or re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", value) is None:
        raise ValueError("Supply a complete lowercase commit object ID, not a ref or CLI option")
    return value


def relative(value):
    if (not isinstance(value, str) or not value or "\\" in value
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise ValueError("Invalid source path")
    p = PurePosixPath(value)
    if not p.parts or p.is_absolute() or any(part in (".", "..", "") or part.lower() == ".git" for part in p.parts) or str(p) != value:
        raise ValueError("Noncanonical source path")
    return p


def no_duplicates(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("Duplicate JSON field: " + key)
        value[key] = item
    return value


def tree(repository, commit):
    commit = commit_id(commit)
    repository = Path(repository).resolve(strict=True)
    kind = subprocess.check_output([GIT, "-C", str(repository), "cat-file", "-t", commit], timeout=20, env=GIT_ENV)
    if kind.strip() != b"commit":
        raise ValueError("Object must be a commit")
    output = subprocess.check_output([GIT, "-C", str(repository), "ls-tree", "-rlz", commit], timeout=20, env=GIT_ENV)
    entries = []
    total = 0
    for record in output.split(b"\0"):
        if not record:
            continue
        metadata, name = record.split(b"\t", 1)
        mode, kind, oid, size = metadata.decode("ascii").split()
        name = name.decode("utf-8")
        relative(name)
        if mode not in ("100644", "100755") or kind != "blob":
            raise ValueError("Unsupported link/submodule/source member: " + name)
        if PurePosixPath(name).name.lower() in {".env", "id_rsa", "id_ed25519"} or name.lower().endswith((".p12", ".pfx", ".pem", ".key")):
            raise ValueError("Potential signing/credential material must not enter the packet: " + name)
        length = int(size)
        total += length
        if length > MAX_FILE or total > MAX_TOTAL or len(entries) >= MAX_FILES:
            raise ValueError("Source preview exceeds bounded export size")
        entries.append(dict(path=name, mode=mode, git_blob=oid, bytes=length))
    if not entries or len({item["path"] for item in entries}) != len(entries):
        raise ValueError("Empty or duplicate source inventory")
    return entries


def blobs(repository, entries):
    """Read exact Git blobs through one bounded plumbing process; no filters/hooks."""
    process = subprocess.Popen([GIT, "-C", str(Path(repository).resolve()), "cat-file", "--batch"],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=GIT_ENV)
    try:
        for entry in entries:
            oid = commit_id(entry["git_blob"])
            process.stdin.write((oid + "\n").encode("ascii"))
            process.stdin.flush()
            header = process.stdout.readline(200).decode("ascii").split()
            if header != [oid, "blob", str(entry["bytes"])]:
                raise ValueError("Git blob identity/length mismatch")
            data = process.stdout.read(entry["bytes"])
            if len(data) != entry["bytes"] or process.stdout.read(1) != b"\n":
                raise ValueError("Truncated source blob")
            yield entry, data
        process.stdin.close()
        if process.wait(timeout=10):
            raise ValueError("Git source export failed")
    finally:
        if not process.stdin.closed:
            process.stdin.close()
        process.stdout.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def scope_index(source, names):
    index = json.loads((source / SCOPE).read_text(), object_pairs_hook=no_duplicates)
    if type(index.get("schema")) is not int or index["schema"] != 1 or not isinstance(index.get("boundaries"), list):
        raise ValueError("Unsupported review boundary index")
    rows = index["boundaries"]
    if any(not isinstance(row, dict) or not isinstance(row.get("id"), str) for row in rows):
        raise ValueError("Malformed review boundary")
    if {row.get("id") for row in rows} != REQUIRED or len(rows) != len(REQUIRED):
        raise ValueError("Missing, duplicate or extra review boundary")
    for row in rows:
        if not isinstance(row.get("question"), str) or not row["question"].strip():
            raise ValueError("Review question missing")
        for key in ("source", "tests"):
            paths = row.get(key)
            if not isinstance(paths, list) or not paths or any(not isinstance(p, str) for p in paths) or len(paths) != len(set(paths)):
                raise ValueError("Missing or duplicate review source/test paths")
            for path in paths:
                relative(path)
                if path not in names:
                    raise ValueError("Review map points outside selected source: " + path)
    return index


def render_review(commit, index):
    lines = ["# Nick independent review source preview", "", "Source commit: `"+commit+"`.",
             "This is not a signed-candidate packet, external review or security certification.",
             "No handoff/publication is authorized by generating it.", "",
             "## Trust-boundary questions", ""]
    for row in index["boundaries"]:
        lines += ["### "+row["id"], "", row["question"], "",
                  "Source: "+", ".join(row["source"]), "Tests: "+", ".join(row["tests"]), ""]
    lines += ["## Verification and missing evidence", "",
              "Verify against the independently selected full commit in the repository; do not trust a manifest alone.",
              "The source folder contains committed blobs only, with no Git metadata. Historical fixture tests may need a real checkout at the selected commit.",
              "Do not execute packet source as part of inspection. Follow SECURITY.md for private findings; do not publish vulnerabilities or private evidence.",
              "Only the selected committed tree is exported. Live incident stores, credentials and untracked private material outside it are not inspected. Tracked source still requires sensitive-data review; filename guards are not a secret-scanning certification.", ""]
    lines += ["- "+value for value in MISSING]
    return "\n".join(lines)+"\n"


def build_packet(repository, commit, output):
    commit = commit_id(commit)
    entries = tree(repository, commit)
    output = Path(output)
    if output.exists():
        raise ValueError("Preserve existing packet; select a fresh directory")
    output.mkdir(mode=0o700)
    source = output / "source"
    source.mkdir(mode=0o700)
    inventory = []
    for entry, data in blobs(repository, entries):
        target = source / entry["path"]
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with target.open("xb") as stream:
            stream.write(data)
        target.chmod(0o600)  # Inspection copy; never make exported source executable.
        inventory.append(dict(entry, sha256=hashlib.sha256(data).hexdigest()))
    index = scope_index(source, {entry["path"] for entry in entries})
    manifest = dict(schema=1, source_commit=commit, source_only_preview=True,
        independent_review_complete=False, ready_to_handoff=False, publication_authorized=False,
        candidate_artifacts=[], missing=MISSING, files=inventory,
        boundary_index_sha256=hashlib.sha256((source/SCOPE).read_bytes()).hexdigest())
    review = render_review(commit, index)
    manifest["review_sha256"] = hashlib.sha256(review.encode()).hexdigest()
    (output/"MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True)+"\n")
    (output/"REVIEW.md").write_text(review)
    verify_packet(repository, commit, output)
    return manifest


def verify_packet(repository, commit, output):
    commit = commit_id(commit)
    output = Path(output).resolve(strict=True)
    for name in ("source", "MANIFEST.json", "REVIEW.md"):
        if (output/name).is_symlink():
            raise ValueError("Linked packet material is not accepted")
    manifest = json.loads((output/"MANIFEST.json").read_text(), object_pairs_hook=no_duplicates)
    keys = {"schema", "source_commit", "source_only_preview", "independent_review_complete", "ready_to_handoff",
            "publication_authorized", "candidate_artifacts", "missing", "files", "boundary_index_sha256", "review_sha256"}
    if (set(manifest) != keys or manifest.get("source_commit") != commit
            or type(manifest.get("schema")) is not int or manifest["schema"] != 1
            or manifest.get("missing") != MISSING):
        raise ValueError("Packet identity/schema/required evidence mismatch")
    if (manifest.get("source_only_preview") is not True or manifest.get("candidate_artifacts") != []
            or any(manifest.get(key) is not False for key in
                   ("independent_review_complete", "ready_to_handoff", "publication_authorized"))):
        raise ValueError("Source preview cannot assert candidate readiness or review approval")
    entries = tree(repository, commit)
    expected = []
    for entry, data in blobs(repository, entries):
        path = output/"source"/entry["path"]
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(output/"source") or path.is_symlink():
            raise ValueError("Source path escaped preview")
        if path.read_bytes() != data:
            raise ValueError("Source does not match selected Git commit: " + entry["path"])
        expected.append(dict(entry, sha256=hashlib.sha256(data).hexdigest()))
    if manifest.get("files") != expected:
        raise ValueError("Packet file inventory changed")
    actual = set()
    for path in (output/"source").rglob("*"):
        if path.is_symlink():
            raise ValueError("Symlink in source preview")
        if path.is_file():
            actual.add(path.relative_to(output/"source").as_posix())
    if actual != {item["path"] for item in entries}:
        raise ValueError("Extra or missing source files")
    if {path.name for path in output.iterdir()} != {"source", "MANIFEST.json", "REVIEW.md"}:
        raise ValueError("Unindexed packet material")
    index = scope_index(output/"source", actual)
    review = render_review(commit, index)
    if ((output/"REVIEW.md").read_text() != review
            or manifest.get("review_sha256") != hashlib.sha256(review.encode()).hexdigest()):
        raise ValueError("Review instructions changed")
    if manifest.get("boundary_index_sha256") != hashlib.sha256((output/"source"/SCOPE).read_bytes()).hexdigest():
        raise ValueError("Review boundary index changed")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True, type=commit_id)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--output", type=Path)
    group.add_argument("--verify", type=Path)
    args = parser.parse_args()
    target = (args.output or args.verify).expanduser().resolve()
    scratch = Path("/Volumes/Lacie/AI-Scratch/codex")
    if not Path("/Volumes/Lacie").is_mount() or not target.is_relative_to(scratch) or target == scratch:
        parser.error("Use a fresh packet directory under mounted LaCie scratch")
    if shutil.disk_usage(scratch).free < 50*1024**3:
        parser.error("50 GiB disk floor")
    os.umask(0o077)
    manifest = verify_packet(REPOSITORY, args.commit, target) if args.verify else build_packet(REPOSITORY, args.commit, target)
    print(json.dumps(dict(source_commit=manifest["source_commit"], files=len(manifest["files"]),
                         packet=str(target), ready_to_handoff=False, publication_authorized=False)))


if __name__ == "__main__":
    main()
