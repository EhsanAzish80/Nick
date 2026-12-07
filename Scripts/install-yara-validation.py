#!/usr/bin/env python3
"""Build the Python rule gate against Nick's exact vendored static engine.

Run with an isolated virtualenv's Python after installing setuptools and wheel.
The binding stays pinned; its bundled libyara is never compiled or linked.
"""
import configparser
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / 'Nick/Core/YARAEngine/Vendor'
URL = 'https://files.pythonhosted.org/packages/51/38/347d1fcde4edabd338d5872ca5759ccfb95ff1cf5207dafded981fd08c4f/yara_python-4.5.4.tar.gz'
SHA = '4c682170f3d5cb3a73aa1bd0dc9ab1c0957437b937b7a83ff6d7ffd366415b9c'

def main():
    if sys.prefix == sys.base_prefix:
        raise SystemExit('Use an isolated virtual environment, not system Python')
    version_text = (VENDOR / 'YARA_VERSION.txt').read_text()
    version = re.search(r'^v([0-9.]+),', version_text).group(1)
    expected = re.search(r'Universal library SHA-256: ([a-f0-9]{64})', version_text).group(1)
    library = VENDOR / 'libyara-universal.a'
    if hashlib.sha256(library.read_bytes()).hexdigest() != expected:
        raise SystemExit('Vendored library does not match its provenance checksum')
    with tempfile.TemporaryDirectory(prefix='NickYaraGate-', dir=os.environ.get('YARA_GATE_BUILD_ROOT')) as temporary:
        root = Path(temporary)
        with urllib.request.urlopen(URL, timeout=90) as response:
            data = response.read(8 * 1024 * 1024 + 1)
        if len(data) > 8 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != SHA:
            raise SystemExit('Python binding source checksum or size mismatch')
        archive = root / 'binding.tar.gz'
        archive.write_bytes(data)
        with tarfile.open(archive) as source:
            for entry in source.getmembers():
                if entry.issym() or entry.islnk() or not (entry.isfile() or entry.isdir()):
                    raise SystemExit('Unexpected archive entry')
                if not (root / entry.name).resolve().is_relative_to(root.resolve()):
                    raise SystemExit('Unsafe archive path')
            source.extractall(root)
        source = root / 'yara_python-4.5.4'
        # setup.py's first include directory is its bundled header tree. Replace
        # that tree as well as selecting external-library mode, avoiding a mixed ABI.
        headers = source / 'yara/libyara/include'
        shutil.rmtree(headers)
        shutil.copytree(VENDOR / 'include', headers)
        config = configparser.ConfigParser()
        config.read(source / 'setup.cfg')
        if not config.has_section('build'): config.add_section('build')
        config['build']['dynamic_linking'] = '1'
        with open(source / 'setup.cfg', 'w') as output: config.write(output)
        libraries = root / 'libraries'
        libraries.mkdir()
        (libraries / 'libyara.a').symlink_to(library)
        env = os.environ.copy()
        env['LDFLAGS'] = '-L' + str(libraries) + ' ' + env.get('LDFLAGS', '')
        env['MACOSX_DEPLOYMENT_TARGET'] = '14.0'
        subprocess.run([sys.executable, 'setup.py', 'bdist_wheel', '--dist-dir', str(root / 'wheels')],
                       cwd=source, env=env, check=True)
        wheel = next((root / 'wheels').glob('*.whl'))
        subprocess.run([sys.executable, '-m', 'pip', 'install', '--no-deps', '--force-reinstall', str(wheel)], check=True)
    # Query the linked library, not merely the binding's package-version string.
    subprocess.run([sys.executable, '-c', '''
import ctypes, yara, sys
lib=ctypes.CDLL(yara.__file__)
get=lib.yr_get_version
get.argtypes=[ctypes.POINTER(ctypes.c_int)]*3
a,b,c=ctypes.c_int(),ctypes.c_int(),ctypes.c_int()
get(ctypes.byref(a),ctypes.byref(b),ctypes.byref(c))
actual=f'{a.value}.{b.value}.{c.value}'
assert actual == sys.argv[1], (actual,sys.argv[1])
assert yara.YARA_VERSION == actual, (yara.YARA_VERSION,actual)
print('Rule gate linked to vendored libyara',actual)
''', version], check=True)

if __name__ == '__main__': main()
