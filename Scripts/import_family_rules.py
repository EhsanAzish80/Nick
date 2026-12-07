#!/usr/bin/env python3
# MARK: - Nick
# Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
# Licensed under AGPL-3.0. See LICENSE for details.
"""
Regenerates Rules/families/ from a YARA Forge release.

    python3 Scripts/import_family_rules.py 20260920

Selection criteria (all must hold):
  * the rule targets macOS / Mach-O or a cross-platform implant known on macOS;
  * it is not a hack-tool, RMM, exploit, "suspicious", or Windows/Linux-only rule;
  * its source repository's license permits redistribution (see ALLOWED);
  * it compiles standalone with the modules Nick's libyara ships (no pe/elf/dotnet/magic).

Rules with a family/malware name and YARA Forge quality >= 70 become
class = "signature" (HIGH); the rest become class = "behavior" (MEDIUM).
Run `python3 Scripts/rules_gate.py lint` and the `fp` gate afterwards.
Requires the matched binding from Scripts/install-yara-validation.py.
"""
import argparse, collections, hashlib, io, json, os, re, sys, urllib.request, zipfile
from pathlib import Path
import yara

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "Rules", "families")
ALLOWED = {
 'https://github.com/Neo23x0/signature-base':'DRL-1.1',
 'https://github.com/SEKOIA-IO/Community':'DRL-1.1',
 'https://github.com/ditekshen/detection':'BSD-2-Clause',
 'https://github.com/mandiant/red_team_tool_countermeasures/':'BSD-2-Clause',
 'https://github.com/chronicle/GCTI':'Apache-2.0',
 'https://github.com/volexity/threat-intel':'BSD-2-Clause',
 'https://github.com/advanced-threat-research/Yara-Rules/':'Apache-2.0',
 'https://github.com/eset/malware-ioc':'BSD-2-Clause',
 'https://github.com/WithSecureLabs/iocs':'BSD-2-Clause',
 'https://github.com/elceef/yara-rulz':'MIT',
 'https://github.com/craiu/yararules':'GPL-3.0',
 'https://github.com/cod3nym/detection-rules/':'DRL-1.1',
 'https://github.com/dr4k0nia/yara-rules':'DRL-1.1',
 'https://github.com/synacktiv/synacktiv-rules':'DRL-1.1',
}
MAC = re.compile(r'(?i)(\bmacos\b|macos_|_macos|\bosx\b|osx_|_osx|\bmac_|_mac_|_mac\b|mach-?o|0xfeedfac[ef]|0xcffaedfe|0xcafebab[ef]|0xbebafeca|atomic.?stealer|\bamos\b|_amos|banshee|cuckoo.?stealer|rustbucket|kandykorn|realst|cloudmensis|smooth.?operator|3cx.*mac|lockbit.*(mac|apple)|gimmick|triangulation|poseidon.?stealer|macsync|odyssey.?stealer|frigidstealer|shlayer|bundlore|pirrit|adload|xcsset|silver.?sparrow|jokerspy|toddlershark|rpcclient|beavertail|ferret)')
EXCLUDE = re.compile(r'(?i)(SUSP|HKTL|INDICATOR|RMM|EXPL|_TOOL_|TOOL_|Hacktool|PUA|_Win_|_Lin_|_Linux|Windows|_Win\b|WIN_|LNK|Maldoc|_Dotnet)')
DROP={'TRELLIX_ARC_Chimera_Recordedtv_Modified','SIGNATURE_BASE_CN_Honker_MAC_IPMAC','SIGNATURE_BASE_Armitage_OSX','SEKOIA_Apt_Lazarus_Backdoored_Jslib'}
GENERIC_JSON = {
    'VOLEXITY_Apt_Malware_Macos_Lightspy_Json_Version',
    'VOLEXITY_Apt_Malware_Macos_Lightspy_Json_Manifest',
}
DROP |= GENERIC_JSON
BINARY_ONLY = {
    'VOLEXITY_Apt_Malware_Macos_Lightspy_Lightloader_Decoded',
    'VOLEXITY_Apt_Malware_Macos_Lightspy_Orchestrator_Decoded',
    'VOLEXITY_Apt_Malware_Macos_Lightspy_Orchestrator_Decoded_Log_Strings',
}
# Preserve existing observation semantics even if upstream quality scores rise.
REVIEW_ONLY = {
    'VOLEXITY_Apt_Malware_Macos_Noknok_Stage_1',
    'DITEKSHEN_MALWARE_Osx_Genieo',
    'SIGNATURE_BASE_OSX_Backdoor_Evilosx',
}
ASSETS = {'20261206': {
    'core': 'edcf7089d95c724bd878dd67f8465989ef081757ccf521e7138db6ec0fabd871',
    'extended': 'ed514270a34a3f17185de6a3df59ea53a5ea813b93b19a368996db5c1bb75c0b',
}}
SIGWORDS=re.compile(r'(?i)(MAL|APT|Implant|Backdoor|Downloader|Dropper|RANSOM|MALWARE|Stealer|Keydnap|Thiefquest|Snaketurla|Evilosx|Bella|Rustbucket|Smoothoperator|Gimmick|Iconic)')
LICURL={'DRL-1.1':'https://github.com/SigmaHQ/Detection-Rule-License','BSD-2-Clause':'https://opensource.org/license/bsd-2-clause','Apache-2.0':'https://www.apache.org/licenses/LICENSE-2.0','MIT':'https://opensource.org/license/mit','GPL-3.0':'https://www.gnu.org/licenses/gpl-3.0.html'}
def split_rules(text):
    out=[]
    for block in re.split(r'\n(?=/\*\n \* YARA Rule Set)', text):
        r=re.search(r'Repository: (\S+)', block); repo=r.group(1) if r else None
        m=re.search(r' \* LICENSE\n \* \n(.*?)\n \*/', block, re.S); lictext=m.group(1) if m else ''
        for rule in re.split(r'\n(?=(?:private |global )*rule \w)', block):
            if re.match(r'(?:private |global )*rule \w', rule):
                out.append((rule.strip(), repo, lictext))
    return out


def download(tag, package, assets_dir=None):
    # The callable boundary validates as well as argparse: callers cannot turn
    # a package/tag into a path or an arbitrary download URL.
    if tag not in ASSETS or package not in ('core', 'extended'):
        raise ValueError('Unsupported pinned rule asset')
    url = f"https://github.com/YARAHQ/yara-forge/releases/download/{tag}/yara-forge-rules-{package}.zip"
    if assets_dir:
        directory = Path(assets_dir).resolve(strict=True)
        filename = 'core.zip' if package == 'core' else 'extended.zip'
        asset = directory / filename
        if asset.is_symlink() or asset.resolve(strict=True).parent != directory:
            raise ValueError('Local rule asset must be a regular file in the selected directory')
        with asset.open('rb') as source:
            data = source.read(32 * 1024 * 1024 + 1)
    else:
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read(32 * 1024 * 1024 + 1)
    if len(data) > 32 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != ASSETS[tag][package]:
        raise ValueError('Rule asset checksum or size mismatch: ' + package)
    archive = zipfile.ZipFile(io.BytesIO(data))
    name = next(n for n in archive.namelist() if n.endswith(".yar"))
    if archive.getinfo(name).file_size > 64 * 1024 * 1024:
        raise ValueError('Expanded rule asset exceeds limit')
    return archive.read(name).decode("utf-8", errors="replace")


def select(texts):
    seen, selected, licenses = set(), [], {}
    for text in texts:
        for rule, repo, lictext in split_rules(text):
            name = re.match(r'(?:private |global )*rule\s+(\w+)', rule).group(1)
            if name in seen or name in DROP or not MAC.search(rule):
                continue
            if rule.startswith(("private", "global")) or EXCLUDE.search(name) or repo not in ALLOWED:
                continue
            imports = [i for i in ["pe", "dotnet", "elf", "hash", "math", "macho", "magic", "cuckoo", "console", "string", "time"]
                       if re.search(r"\b" + i + r"\.", rule)]
            if any(i in ("magic", "cuckoo", "dotnet", "pe", "elf") for i in imports):
                continue
            try:
                yara.compile(source="".join(f'import "{i}"\n' for i in imports) + "\n" + rule)
            except yara.Error:
                continue
            seen.add(name)
            selected.append(dict(name=name, rule=rule, imports=imports, license=ALLOWED[repo], repo=repo))
            licenses[repo] = lictext
    return selected, licenses


def write(tag, selected, licenses):
    SIGWORDS = re.compile(r'(?i)(MAL|APT|Implant|Backdoor|Downloader|Dropper|RANSOM|MALWARE|Stealer|Keydnap|Thiefquest|Snaketurla|Evilosx|Bella|Rustbucket|Smoothoperator|Gimmick|Iconic)')
    LICURL = {'DRL-1.1': 'https://github.com/SigmaHQ/Detection-Rule-License', 'BSD-2-Clause': 'https://opensource.org/license/bsd-2-clause',
              'Apache-2.0': 'https://www.apache.org/licenses/LICENSE-2.0', 'MIT': 'https://opensource.org/license/mit',
              'GPL-3.0': 'https://www.gnu.org/licenses/gpl-3.0.html'}
    os.makedirs(os.path.join(OUT, "LICENSES"), exist_ok=True)
    groups = collections.defaultdict(list)
    for x in selected:
        rule = x["rule"]
        q = re.search(r"quality\s*=\s*(\d+)", rule)
        quality = int(q.group(1)) if q else 0
        cls = "signature" if (quality >= 70 and SIGWORDS.search(x["name"]) and x['name'] not in REVIEW_ONLY) else "behavior"
        sev = "HIGH" if cls == "signature" else "MEDIUM"
        src = re.search(r'source_url\s*=\s*"([^"]+)"', rule)
        src = src.group(1) if src else x["repo"]
        rule = re.sub(r"\n\s*(severity|class|source|license)\s*=\s*[^\n]*", "", rule)
        rule = re.sub(r"(meta:\n)", lambda m: m.group(1) + f'\t\tclass = "{cls}"\n\t\tseverity = "{sev}"\n\t\tsource = "{src}"\n\t\tlicense = "{x["license"]}"\n', rule, count=1)
        if x['name'] in BINARY_ONLY:
            magic = ' or '.join(f'uint32(0) == {value}' for value in [
                '0xfeedface', '0xfeedfacf', '0xcefaedfe', '0xcffaedfe',
                '0xcafebabe', '0xbebafeca', '0xcafebabf', '0xbfbafeca'])
            rule, count = re.subn(r'(\n\s*condition:\s*)(.*)(\n\})\s*$',
                lambda m: m.group(1) + '(' + magic + ') and (\n' + m.group(2) + '\n\t\t)' + m.group(3),
                rule, flags=re.S)
            if count != 1: raise ValueError('Cannot apply binary-format guard: ' + x['name'])
        vendor = re.sub(r"[^a-z0-9]+", "_", x["repo"].rstrip("/").split("/")[-2].lower())
        groups[(vendor, x["repo"], x["license"])].append((x["imports"], rule))
    for (vendor, repo, lic), items in sorted(groups.items()):
        imports = sorted({i for imp, _ in items for i in imp})
        head = (f"// Nick bundled family signatures — {repo}\n//\n"
                f"// Retrieved through YARA Forge release {tag} (https://github.com/YARAHQ/yara-forge)\n"
                f"// and selected by Scripts/import_family_rules.py.\n//\n"
                f"// License: {lic} ({LICURL[lic]}). Full text: Rules/families/LICENSES/{vendor}.txt\n"
                f"// Rule authorship and references are preserved in each rule's metadata.\n")
        body = "".join(f'import "{i}"\n' for i in imports) + ("\n" if imports else "") + "\n\n".join(r for _, r in items) + "\n"
        with open(os.path.join(OUT, f"{vendor}.yar"), "w") as fh:
            fh.write(head + "\n" + body)
        with open(os.path.join(OUT, "LICENSES", f"{vendor}.txt"), "w") as fh:
            fh.write(re.sub(r"^ \* ?", "", licenses[repo], flags=re.M).strip() + "\n")
    return {k[0]: len(v) for k, v in groups.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tag', choices=sorted(ASSETS), help='Reviewed release; add checksum pins before importing a future tag')
    parser.add_argument('--assets-dir', help='Verified local core.zip and extended.zip; no download')
    args = parser.parse_args()
    with open(os.path.join(ROOT, 'Nick/Core/YARAEngine/Vendor/YARA_VERSION.txt')) as f:
        expected = re.search(r'^v([0-9.]+),', f.readline()).group(1)
    if yara.YARA_VERSION != expected:
        raise SystemExit('Use Scripts/install-yara-validation.py to match the native engine')
    selected, licenses = select([download(args.tag, 'core', args.assets_dir), download(args.tag, 'extended', args.assets_dir)])
    groups = write(args.tag, selected, licenses)
    provenance = {'release': args.tag, 'assetSHA256': ASSETS[args.tag], 'ruleCount': len(selected),
        'vendorCounts': groups, 'excludedGenericJSON': sorted(GENERIC_JSON),
        'machOFormatRequired': sorted(BINARY_ONLY), 'reviewOnly': sorted(REVIEW_ONLY),
        'rules': [{'id': x['name'], 'source': x['repo'], 'license': x['license']} for x in selected]}
    with open(os.path.join(OUT, 'PROVENANCE.json'), 'w') as f:
        json.dump(provenance, f, indent=2, sort_keys=True); f.write('\n')
    print(groups)


if __name__ == "__main__":
    main()
