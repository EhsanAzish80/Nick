#!/usr/bin/env python3
"""Capture native packaging receipts and assemble validation inputs; never publish."""
import argparse
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_release_record as record

CI_PRODUCERS = {'build-and-test':'github-actions', 'SonarCloud Code Analysis':'sonarqubecloud'}
APPROVED_ROOTS=(Path(__file__).resolve().parents[1],Path('/Volumes/Lacie/AI-Scratch/codex'),
                Path('/Volumes/Lacie/NickDiagnosticArchives-20261207'))


def write(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write('\n')


def confined_path(value):
    # Check the lexical path before resolve/stat can disclose outside filesystem state.
    lexical=Path(os.path.normpath(str(value)))
    if not lexical.is_absolute() or not any(lexical != root and lexical.is_relative_to(root) for root in APPROVED_ROOTS):
        raise ValueError('Path is outside approved evidence storage')
    resolved=lexical.resolve()
    if not any(resolved != root and resolved.is_relative_to(root) for root in APPROVED_ROOTS):
        raise ValueError('Evidence symlink leaves approved storage')
    return resolved


def directory(value, fresh=False):
    p=confined_path(value)
    if fresh:
        p.mkdir(mode=0o700)
    elif not p.is_dir():
        raise ValueError('Evidence directory is missing')
    return p


def source_context(project):
    project=Path(project)
    if project != Path(__file__).resolve().parents[1]:
        raise ValueError("Source project must match this evidence producer checkout")
    commit=subprocess.check_output(['/usr/bin/git','-C',str(project),'rev-parse','HEAD'],text=True).strip()
    dirty=subprocess.check_output(['/usr/bin/git','-C',str(project),'status','--porcelain','--untracked-files=normal'],text=True)
    if not re.fullmatch(r'[a-f0-9]{40}',commit) or dirty:
        raise ValueError('Release/test source must be committed and clean')
    return dict(project=str(project),commit=commit,source_clean=True)


def command_path(value):
    if not isinstance(value,str) or not re.fullmatch(r"/[A-Za-z0-9_./ -]+",value):
        raise ValueError('Native command needs an absolute canonical artifact path')
    canonical=confined_path(value)
    if str(canonical)!=value:
        raise ValueError('Native command path must be canonical')


def validated_command(argv):
    # Fixed command forms, not a general command runner. Every operand is typed.
    if not isinstance(argv,list) or not all(isinstance(value,str) for value in argv):
        raise ValueError('Invalid native command')
    if len(argv)==3 and argv[:2] in (["/usr/bin/dwarfdump","--uuid"], ["/usr/sbin/pkgutil","--check-signature"]):
        command_path(argv[2])
    elif len(argv)==6 and argv[:5]==["/usr/sbin/spctl","-a","-vv","-t","install"]:
        command_path(argv[5])
    elif len(argv)==4 and argv[:2]==["/usr/bin/xcrun","stapler"] and argv[2] in ('staple','validate'):
        command_path(argv[3])
    elif len(argv)==9 and argv[:3]==["/usr/bin/xcrun","notarytool","submit"] and argv[4]=='--keychain-profile' and argv[6:]==['--wait','--output-format','json']:
        command_path(argv[3]);profile_argument(argv[5])
    elif len(argv)==6 and argv[:3]==["/usr/bin/xcrun","notarytool","log"] and argv[4]=='--keychain-profile':
        if not re.fullmatch(record.UUID_PATTERN,argv[3]):
            raise ValueError('Invalid notarization job ID')
        profile_argument(argv[5])
    elif len(argv)==7 and argv[:6]==["/usr/bin/xcrun","xcresulttool","get","test-results","summary","--path"]:
        command_path(argv[6])
    elif len(argv)==16 and argv[:4]==["/usr/bin/xcrun","xcodebuild","test","-project"]:
        if (argv[5:10]!=['-scheme','Nick','-destination','platform=macOS','-derivedDataPath']
                or argv[11]!='-resultBundlePath' or argv[14:]!=['CODE_SIGNING_ALLOWED=NO','ONLY_ACTIVE_ARCH=YES']
                or not re.fullmatch(r'CURRENT_PROJECT_VERSION=[1-9][0-9]{0,8}',argv[13])):
            raise ValueError('Unsupported Xcode test arguments')
        for index in (4,10,12):command_path(argv[index])
    elif len(argv)==5 and argv[:4]==['gh','api','--paginate','--slurp'] and re.fullmatch(r'repos/EhsanAzish80/Nick/commits/[a-f0-9]{40}/check-runs',argv[4]):
        pass
    else:
        raise ValueError('Unsupported native command or arguments')
    return tuple(argv)


def profile_argument(value):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,79}',value):
        raise ValueError('Invalid Keychain profile name')


def run(argv, output, stem, timeout=120, read_output=True):
    argv=validated_command(argv)
    stdout=output/(stem+'.stdout.txt');stderr=output/(stem+'.stderr.txt')
    with stdout.open('x') as out, stderr.open('x') as err:
        result=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=out,stderr=err,text=True,timeout=timeout)
    receipt=output/(stem+'.command.json')
    write(receipt,dict(argv=argv,exit_code=result.returncode,
                       stdout_sha256=record.sha(stdout),stderr_sha256=record.sha(stderr)))
    if result.returncode:
        raise ValueError(stem+' failed; native output retained')
    return stdout.read_text() if read_output else '',[receipt,stdout,stderr]


def emit(output, kind, identity, payload, sources, **extra):
    producer=output/(kind+'-producer.json');write(producer,payload)
    receipt=output/(kind+'.json')
    write(receipt,dict(kind=kind,complete=True,identity=identity,payload=payload,
        sources=[dict(path=str(p),sha256=record.sha(p)) for p in [producer]+sources],**extra))
    return dict(path=str(receipt),sha256=record.sha(receipt))


def parse_uuids(output):
    rows=re.findall(r'^UUID:\s+([A-Fa-f0-9-]+)\s+\(([^)]+)\)',output,re.M)
    if not rows or len({arch for _,arch in rows}) != len(rows):
        raise ValueError('Missing or duplicate Mach-O UUID architecture')
    if any(not re.fullmatch(record.UUID_PATTERN,value) for value,_ in rows):
        raise ValueError('Invalid Mach-O UUID')
    return {arch:value.upper() for value,arch in rows}


def capture_symbols(app, archive, output, identity):
    components={};sources=[]
    for name in ('Nick','NickExtension','NickNetFilter'):
        executable=name if name=='Nick' else 'com.ehsanazish.nick.'+name
        bundle=app if name=='Nick' else app/'Contents/Library/SystemExtensions'/(executable+'.systemextension')
        info=record.path(bundle/'Contents/Info.plist')
        metadata=plistlib.loads(info.read_bytes())
        if str(metadata['CFBundleVersion']) != identity['build'] or metadata['CFBundleExecutable'] != executable:
            raise ValueError('App/extension build or executable mismatch')
        binary=record.path(bundle/'Contents/MacOS'/executable)
        # Xcode names dSYM bundles after the product bundle (including its suffix),
        # while the DWARF member keeps the executable name.
        dsym=record.path(archive/'dSYMs'/(bundle.name+'.dSYM')/'Contents/Resources/DWARF'/executable)
        binary_text,first=run(['/usr/bin/dwarfdump','--uuid',str(binary)],output,name+'-binary-uuid')
        dsym_text,second=run(['/usr/bin/dwarfdump','--uuid',str(dsym)],output,name+'-dsym-uuid')
        binary_uuids,dsym_uuids=parse_uuids(binary_text),parse_uuids(dsym_text)
        if binary_uuids != dsym_uuids:
            raise ValueError('App/extension dSYM UUID mismatch')
        components[name]=dict(binary_uuids=binary_uuids,dsym_uuids=dsym_uuids)
        sources += [info,binary,dsym]+first+second
    return emit(output,'symbols',identity,dict(components=components),sources)


def capture_package(args):
    output=directory(args.evidence)
    context=record.load(output/'source-context.json')
    if source_context(args.project) != context:
        raise ValueError('Source changed after the archive began')
    if (not re.fullmatch(r'[1-9][0-9]{0,8}',args.build)
            or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',args.version)):
        raise ValueError('Invalid candidate build/version')
    app_info=plistlib.loads(record.path(args.app/'Contents/Info.plist').read_bytes())
    if str(app_info['CFBundleVersion'])!=args.build or app_info['CFBundleShortVersionString']!=args.version:
        raise ValueError('Packaged app build/version differs')
    package=record.path(args.package)
    before=record.sha(package)
    notary=None;notary_sources=[];association=None;staple_sources=[];gate_sources=[]
    if args.notarize:
        # Keep the exact submitted bytes: stapling changes the package digest.
        submitted=output/'submitted.pkg'
        with package.open('rb') as source, submitted.open('xb') as destination:
            shutil.copyfileobj(source,destination,1024*1024)
        if record.sha(submitted) != before:
            raise ValueError('Submitted package copy changed')
        text,submission_sources=run(['/usr/bin/xcrun','notarytool','submit',str(package),
            '--keychain-profile',args.notary_profile,'--wait','--output-format','json'],output,'notary-submit',3600)
        submission=json.loads(text,object_pairs_hook=record.no_duplicates)
        if submission['status'] != 'Accepted' or not re.fullmatch(record.UUID_PATTERN,submission['id']):
            raise ValueError('Apple did not accept the submission')
        text,log_sources=run(['/usr/bin/xcrun','notarytool','log',submission['id'],
            '--keychain-profile',args.notary_profile],output,'notary-log')
        notary=json.loads(text,object_pairs_hook=record.no_duplicates)
        if (notary['status'] != 'Accepted' or notary['jobId'] != submission['id']
                or notary['sha256'] != before or record.sha(package) != before):
            raise ValueError('Native notarization log does not match the submitted package')
        _,staple_sources=run(['/usr/bin/xcrun','stapler','staple',str(package)],output,'stapler-staple')
        _,validate_sources=run(['/usr/bin/xcrun','stapler','validate',str(package)],output,'stapler-validate')
        staple_sources += validate_sources
        _,gate_sources=run(['/usr/sbin/spctl','-a','-vv','-t','install',str(package)],output,'gatekeeper')
        after=record.sha(package)
        association=output/'package-finalization.json'
        write(association,dict(operation='stapler-staple',exit_code=0,
            submission_sha256=before,final_sha256=after,notarization_id=submission['id'],
            submitted_package=str(submitted)))
        notary_sources=[submitted,association]+submission_sources+log_sources+staple_sources+gate_sources
    final=record.sha(package)
    identity=dict(build=args.build,commit=context['commit'],installer_sha256=final)
    signature,signature_sources=run(['/usr/sbin/pkgutil','--check-signature',str(package)],output,'package-signature')
    if ('Developer ID Installer: ehsan azish (UXGW5V3BY6)' not in signature
            or re.search(r'Status: (invalid signature|no signature)',signature)):
        raise ValueError('Unexpected or invalid installer signing identity')
    if source_context(args.project) != context or record.sha(package) != final:
        raise ValueError('Source or final package changed during evidence capture')
    receipts={}
    if notary:
        receipts['notarization']=emit(output,'notarization',identity,notary,notary_sources,
            finalization=dict(path=str(association),sha256=record.sha(association)))
        receipts['stapling']=emit(output,'stapling',identity,dict(exit_code=0,installer_sha256=final),staple_sources+signature_sources)
        receipts['gatekeeper']=emit(output,'gatekeeper',identity,dict(exit_code=0,installer_sha256=final),gate_sources+signature_sources)
    receipts['symbols']=capture_symbols(directory(args.app),directory(args.archive),output,identity)
    spec=dict(schema=1,version=args.version,channel=args.channel,identity=identity,package=str(package),
              required_ci=['build-and-test','SonarCloud Code Analysis'],
              required_ci_apps=CI_PRODUCERS,receipts=receipts)
    write(output/'packaging-manifest.json',spec)
    # Missing protection/performance/test evidence stays incomplete, including private builds.
    private,public=record.generate(spec)
    save_record(output/'packaging-record',private,public)
    print('Packaging evidence:',output/'packaging-manifest.json')
    print('Record incomplete until candidate validation is attached; nothing published.')


def ci_payload(native, commit, required, producers=None):
    producers = CI_PRODUCERS if producers is None else producers
    if not set(required) <= set(producers):
        raise ValueError("Required CI producers must be pinned")
    pages=native if isinstance(native,list) else [native]
    selected={}
    for page in pages:
        for check in page['check_runs']:
            if (check['name'] in required and check.get('head_sha')==commit
                    and check.get('app',{}).get('slug')==producers[check['name']]):
                previous=selected.get(check['name'])
                if previous is None or check['id']>previous['id']:
                    selected[check['name']]=check
    if set(selected)!=set(required):
        raise ValueError('Required exact-head CI checks missing')
    return dict(runs=[dict(name=name,head_sha=commit,status=selected[name]['status'],
        conclusion=selected[name]['conclusion'],app_slug=selected[name]['app']['slug'],
        url=selected[name].get('html_url','')) for name in sorted(required)])


def xcode_payload(native):
    if native['result']!='Passed' or native.get('expectedFailures',0)!=0:
        raise ValueError('Xcode result is not a clean pass')
    return dict(total=native['totalTestCount'],passed=native['passedTests'],
                skipped=native['skippedTests'],failed=native['failedTests'])


def save_record(output,private,public):
    directory(output,fresh=True)
    write(output/'private.json',private);write(output/'public.json',public)
    (output/'PUBLIC.md').write_text(record.markdown(public))


def finalize(args):
    spec=record.load(args.packaging_manifest)
    inputs=record.load(args.validation_inputs) if getattr(args,'validation_inputs',None) else dict(source_commit=spec['identity']['commit'])
    for key in ('ci_native','xcode_session','protection','candidate','verdict'):
        value=getattr(args,key,None)
        if value:
            if key in inputs and record.path(inputs[key])!=record.path(value):
                raise ValueError('Conflicting validation inputs')
            inputs[key]=str(record.path(value))
    output=directory(args.output,fresh=True)
    if getattr(args,'capture_ci',False):
        if inputs.get('ci_native'):
            raise ValueError('Choose supplied native CI or live exact-head capture')
        capture_ci(argparse.Namespace(commit=spec['identity']['commit'],output=output/'ci-capture'))
        inputs['ci_native']=str(output/'ci-capture/ci-native.json')
    identity=spec['identity'];receipts=dict(spec['receipts'])
    if inputs['source_commit']!=identity['commit']:
        raise ValueError('Validation inputs are from another source commit')
    if inputs.get('ci_native'):
        native_path=record.path(inputs['ci_native'])
        receipts['ci']=emit(output,'ci',identity,ci_payload(record.load(native_path),identity['commit'],spec['required_ci'],spec['required_ci_apps']),[native_path])
    if inputs.get('xcode_session'):
        session_path=record.path(inputs['xcode_session']);session=record.load(session_path)
        if (session['source_before']!=session['source_after'] or session['source_before']['source_clean'] is not True
                or session['source_before']['commit']!=identity['commit'] or session['exit_code']!=0
                or session['build']!=identity['build']):
            raise ValueError('Xcode source/build association differs from the package')
        summary=record.path(session['summary']['path'])
        if record.sha(summary)!=session['summary']['sha256']:
            raise ValueError('Native xcresult summary changed')
        bundle=directory(session['result_bundle'])
        inventory_path=record.path(session['result_bundle_inventory']['path'])
        if record.sha(inventory_path)!=session['result_bundle_inventory']['sha256']:
            raise ValueError('xcresult file inventory changed')
        inventory=record.load(inventory_path)
        actual={str(p.relative_to(bundle)) for p in bundle.rglob('*') if p.is_file()}
        if len(inventory)!=len(actual) or {row['relative_path'] for row in inventory}!=actual:
            raise ValueError('xcresult contents differ from recorded inventory')
        bundle_files=[]
        for row in inventory:
            p=record.path(bundle/row['relative_path'])
            if not p.is_relative_to(bundle) or record.sha(p)!=row['sha256']:
                raise ValueError('xcresult content changed')
            bundle_files.append(p)
        receipts['xcode']=emit(output,'xcode',identity,xcode_payload(record.load(summary)),
                              [session_path,summary,inventory_path]+bundle_files)
    if inputs.get('protection'):
        p=record.path(inputs['protection'])
        receipts['protection']=emit(output,'protection',identity,dict(adapted_evidence=str(p)),[p])
    if inputs.get('candidate') or inputs.get('verdict'):
        candidate=record.path(inputs['candidate']);verdict=record.path(inputs['verdict'])
        receipts['performance']=emit(output,'performance',identity,dict(candidate=str(candidate),verdict=str(verdict)),[candidate,verdict])
    spec['receipts']=receipts
    write(output/'record-input.json',spec)
    private,public=record.generate(spec)
    save_record(output/'record',private,public)
    print('Release evidence record:',output/'record/private.json')
    return 0 if private['complete'] else 2



def capture_tests(args):
    if not re.fullmatch(r'[1-9][0-9]{0,8}',args.build):
        raise ValueError('Use a positive test build number')
    before=source_context(args.project)
    output=directory(args.output,fresh=True)
    bundle=output/'Tests.xcresult'
    # This command is used only when a test run is explicitly requested.
    run(['/usr/bin/xcrun','xcodebuild','test','-project',str(args.project/'Nick.xcodeproj'),
         '-scheme','Nick','-destination','platform=macOS','-derivedDataPath',str(output/'DerivedData'),
         '-resultBundlePath',str(bundle),'CURRENT_PROJECT_VERSION='+args.build,
         'CODE_SIGNING_ALLOWED=NO','ONLY_ACTIVE_ARCH=YES'],output,'xcode-test',3600,read_output=False)
    after=source_context(args.project)
    if before!=after:
        raise ValueError('Test source changed during Xcode run')
    text,_=run(['/usr/bin/xcrun','xcresulttool','get','test-results','summary','--path',str(bundle)],output,'xcresult-summary')
    native=json.loads(text,object_pairs_hook=record.no_duplicates)
    xcode_payload(native)
    summary=output/'xcresult-summary.json';write(summary,native)
    inventory=output/'xcresult-files.json'
    write(inventory,[dict(relative_path=str(p.relative_to(bundle)),sha256=record.sha(p))
                     for p in sorted(bundle.rglob('*')) if p.is_file()])
    session=output/'test-session.json'
    write(session,dict(source_before=before,source_after=after,build=args.build,exit_code=0,
        result_bundle=str(bundle),summary=dict(path=str(summary),sha256=record.sha(summary)),
        result_bundle_inventory=dict(path=str(inventory),sha256=record.sha(inventory))))
    print('Native Xcode session:',session)


def capture_ci(args):
    if not re.fullmatch(r'[a-f0-9]{40}',args.commit):
        raise ValueError('Use an exact source commit')
    output=directory(args.output,fresh=True)
    text,_=run(['gh','api','--paginate','--slurp',
        'repos/EhsanAzish80/Nick/commits/'+args.commit+'/check-runs'],output,'github-check-runs')
    native=json.loads(text,object_pairs_hook=record.no_duplicates)
    result=output/'ci-native.json';write(result,native)
    print('Native exact-head CI:',result)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    begin=sub.add_parser('begin');begin.add_argument('--project',type=Path,required=True);begin.add_argument('--output',type=Path,required=True)
    capture=sub.add_parser('package')
    for name in ('project','package','archive','app','evidence'):capture.add_argument('--'+name,type=Path,required=True)
    for name in ('build','version'):capture.add_argument('--'+name,required=True)
    capture.add_argument('--channel',choices=('private','public'),default='private')
    capture.add_argument('--notarize',action='store_true');capture.add_argument('--notary-profile',default='NickNotary')
    finish=sub.add_parser('finalize')
    for name in ('packaging-manifest','output'):finish.add_argument('--'+name,type=Path,required=True)
    for name in ('validation-inputs','ci-native','xcode-session','protection','candidate','verdict'):
        finish.add_argument('--'+name,type=Path)
    finish.add_argument('--capture-ci',action='store_true')
    tests=sub.add_parser('test')
    tests.add_argument('--project',type=Path,required=True)
    tests.add_argument('--output',type=Path,required=True)
    tests.add_argument('--build',required=True)
    ci=sub.add_parser('ci')
    ci.add_argument('--commit',required=True)
    ci.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.action=='begin':
        context=source_context(args.project);output=directory(args.output,fresh=True)
        write(output/'source-context.json',context)
    elif args.action=='package':capture_package(args)
    elif args.action=='test':capture_tests(args)
    elif args.action=='ci':capture_ci(args)
    else:return finalize(args)
    return 0


if __name__=='__main__':
    raise SystemExit(main())
