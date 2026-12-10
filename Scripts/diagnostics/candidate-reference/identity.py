"""Verify installed code against the signed diagnostic build before collection."""
import hashlib
import json
import platform
import plistlib
from pathlib import Path
import re
import subprocess
from paths import permitted_path

APP = Path("/Applications/Nick.app")
IDENTIFIERS = ("NickExtension", "NickNetFilter")


def sha(path):
    return hashlib.sha256(permitted_path(path).read_bytes()).hexdigest()


def code_hash(bundle):
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(bundle)],
                   check=True, capture_output=True)
    output = subprocess.run(["/usr/bin/codesign", "-d", "--verbose=4", str(bundle)],
                            check=True, capture_output=True, text=True).stderr
    if "TeamIdentifier=UXGW5V3BY6" not in output:
        raise ValueError("Unexpected component signing team")
    match = re.search(r"^CDHash=(\w+)$", output, re.M)
    if not match:
        raise ValueError("Component CDHash unavailable")
    return match[1]


def resources_hash(app):
    resources = app / "Contents/Resources"
    digest = hashlib.sha256()
    for path in sorted(resources.rglob("*")):
        if path.is_file() and not path.is_symlink():
            digest.update(str(path.relative_to(resources)).encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def runtime_rules_hash():
    digest = hashlib.sha256()
    for name in ("signatures.db", "signatures.db-wal"):
        path = Path("/Library/Application Support/com.ehsanazish.nick") / name
        digest.update(name.encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest() if path.exists() else b"absent")
    return digest.hexdigest()


def expected_code(app):
    bundles = {"app": app}
    bundles.update({name: app / "Contents/Library/SystemExtensions" /
                    ("com.ehsanazish.nick." + name + ".systemextension")
                    for name in IDENTIFIERS})
    return {key: code_hash(bundle) for key, bundle in bundles.items()}


def verify(manifest):
    if sha(Path(manifest["installer"])) != manifest["installer_sha256"]:
        raise ValueError("Installer bytes changed")
    with (APP / "Contents/Info.plist").open("rb") as stream:
        build = str(plistlib.load(stream)["CFBundleVersion"])
    if build != manifest["expected_build"]:
        raise ValueError("Install diagnostic build " + manifest["expected_build"] + " before collection")
    hashes = {"app": code_hash(APP)}
    processes = subprocess.check_output(["/bin/ps", "-axo", "pid=,comm="], text=True).splitlines()
    for name in IDENTIFIERS:
        suffix = "/com.ehsanazish.nick." + name
        matches = [line.strip().split(None, 1) for line in processes if line.strip().endswith(suffix)]
        if len(matches) != 1 or not matches[0][1].startswith("/Library/SystemExtensions/"):
            raise ValueError("Cannot verify active " + name)
        bundle = Path(matches[0][1]).parents[2]
        hashes[name] = code_hash(bundle)
    if hashes != manifest["component_cdhash"]:
        raise ValueError("Installed code differs from the signed diagnostic build")
    resources = resources_hash(APP)
    if resources != manifest["resources_sha256"]:
        raise ValueError("Installed bundled resources differ")
    settings = Path("/Library/Application Support/com.ehsanazish.nick/state/settings.json")
    return dict(build=build, endpoint_build=build, network_build=build,
        commit=manifest["source_commit"], installer_sha256=manifest["installer_sha256"],
        rules_sha256=hashlib.sha256((resources + runtime_rules_hash()).encode()).hexdigest(), settings_sha256=hashlib.sha256(settings.read_bytes()).hexdigest(),
        macos=subprocess.check_output(["/usr/bin/sw_vers", "-buildVersion"], text=True).strip(),
        reference_mac=hashlib.sha256((platform.node() + "/" + platform.machine()).encode()).hexdigest())
