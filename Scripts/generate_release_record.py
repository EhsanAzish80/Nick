#!/usr/bin/env python3
"""Generate deterministic private/public release records from pinned local receipts.

Does not build, sign, upload, merge, change an appcast or authorize publication.
Receipts describe their producer's observations; this is not remote attestation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

UUID_PATTERN = r'[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}'
KINDS = ('notarization', 'stapling', 'gatekeeper', 'ci', 'xcode', 'symbols', 'protection', 'performance')
ROOTS = (Path(__file__).resolve().parents[1], Path('/Volumes/Lacie/AI-Scratch/codex'),
         Path('/Volumes/Lacie/NickDiagnosticArchives-20261207'))


def path(value):
    lexical = Path(os.path.normpath(str(value)))
    if not lexical.is_absolute() or not any(lexical != root and lexical.is_relative_to(root) for root in ROOTS):
        raise ValueError('Evidence path is outside approved storage')
    p = lexical.resolve(strict=True)
    if not any(p != root and p.is_relative_to(root) for root in ROOTS) or not p.is_file():
        raise ValueError('Evidence must be a file under the checkout or approved LaCie storage')
    return p


def sha(p):
    digest = hashlib.sha256()
    with p.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def canonical(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def no_duplicates(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('Duplicate JSON field: ' + key)
        result[key] = value
    return result


def load(p):
    return json.loads(path(p).read_text(), object_pairs_hook=no_duplicates)


def matches(actual, expected):
    return (actual.get('build') == expected['build'] and actual.get('commit') == expected['commit']
            and actual.get('installer_sha256') == expected['installer_sha256'])


def generate(spec):
    errors, receipts, inventory = [], {}, []
    identity = spec['identity']
    if (not re.fullmatch(r'[1-9][0-9]{0,8}', identity['build'])
            or not re.fullmatch(r'[a-f0-9]{40}', identity['commit'])
            or not re.fullmatch(r'[a-f0-9]{64}', identity['installer_sha256'])
            or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', spec['version'])
            or spec['channel'] not in ('private', 'public')):
        raise ValueError('Invalid release identity')
    try:
        package = path(spec['package'])
        actual_sha = sha(package)
        inventory.append(dict(role='installer', path=str(package), sha256=actual_sha))
        if actual_sha != identity['installer_sha256']:
            errors.append('Installer hash differs from the release identity')
    except (OSError, ValueError) as error:
        errors.append('Installer unavailable: ' + str(error))
    for kind in KINDS:
        try:
            item = spec['receipts'][kind]
            p = path(item['path'])
            actual_sha = sha(p)
            if actual_sha != item['sha256']:
                raise ValueError('Receipt hash changed')
            receipt = load(p)
            if receipt['kind'] != kind or receipt['complete'] is not True or not matches(receipt['identity'], identity):
                raise ValueError('Receipt incomplete or associated with another candidate')
            sources = receipt['sources']
            if not sources:
                raise ValueError('Producer source artifacts are missing')
            for source in sources:
                source_path = path(source['path'])
                if sha(source_path) != source['sha256']:
                    raise ValueError('Producer source artifact changed')
                inventory.append(dict(role=kind + '/source', path=str(source_path), sha256=source['sha256']))
            data = receipt['payload']
            if kind not in ('protection', 'performance') and load(sources[0]['path']) != data:
                raise ValueError('Receipt payload differs from its pinned producer output')
            if kind == 'notarization':
                submitted_sha = identity['installer_sha256']
                if 'finalization' in receipt:
                    finalization = receipt['finalization']
                    association_path = path(finalization['path'])
                    if (sha(association_path) != finalization['sha256']
                            or not any(path(source['path']) == association_path for source in sources)):
                        raise ValueError('Package finalization source changed or unpinned')
                    association = load(association_path)
                    submitted = path(association['submitted_package'])
                    submitted_sha = association['submission_sha256']
                    if (association['operation'] != 'stapler-staple' or association['exit_code'] != 0
                            or association['final_sha256'] != identity['installer_sha256']
                            or association['notarization_id'] != data.get('jobId', data.get('id'))
                            or sha(submitted) != submitted_sha
                            or not any(path(source['path']) == submitted for source in sources)):
                        raise ValueError('Submitted-to-stapled package chain does not match')
                if (data['status'] != 'Accepted' or data['sha256'] != submitted_sha
                        or not re.fullmatch(UUID_PATTERN, data.get('jobId', data.get('id', '')))):
                    raise ValueError('Notarization was not accepted')
            elif kind in ('stapling', 'gatekeeper'):
                if (type(data['exit_code']) is not int or data['exit_code'] != 0
                        or data['installer_sha256'] != identity['installer_sha256']):
                    raise ValueError('Verification failed')
            elif kind == 'ci':
                required = spec['required_ci']
                runs = data['runs']
                producers = spec['required_ci_apps']
                if set(producers) != set(required):
                    raise ValueError('Required CI producer inventory differs')
                if not required or len(set(required)) != len(required):
                    raise ValueError('Required CI inventory is missing or duplicated')
                names = [run['name'] for run in runs]
                if set(names) != set(required) or len(names) != len(set(names)):
                    raise ValueError('CI inventory does not match required checks')
                if any(run['head_sha'] != identity['commit'] or run['conclusion'] != 'success'
                       or run['status'] != 'completed' or run['app_slug'] != producers[run['name']] for run in runs):
                    raise ValueError('CI is not successful on the exact source commit')
            elif kind == 'xcode':
                counts = [data[key] for key in ('total', 'passed', 'skipped', 'failed')]
                if (any(type(value) is not int or value < 0 for value in counts)
                        or data['total'] <= 0 or data['failed'] != 0
                        or data['passed'] + data['skipped'] != data['total']):
                    raise ValueError('Invalid Xcode results or test failures')
            elif kind == 'symbols':
                components = data['components']
                if set(components) != {'Nick', 'NickExtension', 'NickNetFilter'}:
                    raise ValueError('Missing app or extension symbols')
                for component in components.values():
                    binary, symbols = component['binary_uuids'], component['dsym_uuids']
                    if not binary or binary != symbols or any(not re.fullmatch(UUID_PATTERN, value) for value in binary.values()):
                        raise ValueError('Binary and dSYM UUIDs differ')
            elif kind == 'protection':
                observed = load(data['adapted_evidence'])
                if not any(path(source['path']) == path(data['adapted_evidence']) for source in sources):
                    raise ValueError('Protection evidence is not a pinned source')
                for section, rows in (('scorecard', 'rows'), ('replay', 'events')):
                    value = observed[section]
                    if value['complete'] is not True or not matches(value['identity'], identity) or not value[rows]:
                        raise ValueError('Protection evidence incomplete or different candidate')
            elif kind == 'performance':
                candidate = load(data['candidate'])
                verdict = load(data['verdict'])
                for key in ('candidate', 'verdict'):
                    if not any(path(source['path']) == path(data[key]) for source in sources):
                        raise ValueError('Gate evidence is not a pinned source')
                if (not matches(candidate['identity'], identity) or candidate['stage'] != 'release'
                        or verdict['stage'] != 'release' or verdict['passed'] is not True
                        or verdict['candidate_sha256'] != canonical(candidate)):
                    raise ValueError('Missing release-stage gate pass for the exact candidate')
            receipts[kind] = receipt
            inventory.append(dict(role=kind, path=str(p), sha256=actual_sha))
        except (OSError, ValueError, KeyError, TypeError) as error:
            errors.append(kind + ': ' + str(error))
    if 'protection' in receipts and 'performance' in receipts:
        adapted=load(receipts['protection']['payload']['adapted_evidence'])
        gated=load(receipts['performance']['payload']['candidate'])
        if any(adapted.get(section)!=gated.get(section) for section in ('scorecard','replay')):
            errors.append('Protection report differs from the evidence used in the candidate gate')
    record = dict(schema=1, identity=identity, version=spec['version'], channel=spec['channel'],
        complete=not errors, ready_for_maintainer_review=not errors, signoff_ready=False,
        manual_verification_required=True, publication_authorized=False,
        failures=errors, receipts=receipts, inventory=sorted(inventory, key=lambda item:(item['role'],item['path'])))
    # The public record is constructed from a closed field allowlist. Raw receipt
    # fields, source paths, machine identifiers, private URLs and notes never enter it.
    public = dict(schema=1, version=spec['version'], build=identity['build'], commit=identity['commit'],
                  complete=not errors, evidence_status={kind:kind in receipts for kind in KINDS})
    if 'xcode' in receipts:
        public['xcode'] = {key:receipts['xcode']['payload'][key] for key in ('total','passed','skipped','failed')}
    return record, public


def markdown(public):
    lines = ['# Nick ' + public['version'] + ' — build ' + public['build'], '',
             'Source commit: `' + public['commit'] + '`', '',
             'Evidence complete: ' + str(public['complete']), '',
             '| Check | Complete |', '|---|---|']
    lines += ['| ' + kind + ' | ' + str(public['evidence_status'][kind]) + ' |' for kind in KINDS]
    if 'xcode' in public:
        c=public['xcode']
        lines += ['', 'Xcode: %d total, %d passed, %d skipped, %d failed.' % (c['total'],c['passed'],c['skipped'],c['failed'])]
    lines += ['', 'Generated evidence summary. Publication requires a separate maintainer decision.']
    return '\n'.join(lines) + '\n'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest',required=True,type=Path)
    parser.add_argument('--output-dir',required=True,type=Path)
    args=parser.parse_args()
    record,public=generate(load(args.manifest))
    output=Path(os.path.normpath(str(args.output_dir)))
    if not output.is_absolute() or not any(output != root and output.is_relative_to(root) for root in ROOTS):
        parser.error("Output must be under approved storage")
    output=output.resolve()
    if not any(output != root and output.is_relative_to(root) for root in ROOTS):
        parser.error('Output must be under the checkout or approved LaCie storage')
    output.mkdir(mode=0o700)
    for name,value in (('private.json',record),('public.json',public)):
        with (output/name).open('x') as stream:
            json.dump(value,stream,sort_keys=True,indent=2,allow_nan=False);stream.write('\n')
    (output/'PUBLIC.md').write_text(markdown(public))
    return 0 if record['complete'] else 2


if __name__=='__main__':
    raise SystemExit(main())
