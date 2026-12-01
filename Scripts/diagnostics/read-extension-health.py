#!/usr/bin/python3
"""Read legacy or packed Nick health JSON locally, with bounded expansion.

No settings, workload, profiler attachment, uploads or file writes. Root-owned
health files may require the user to run this from an administrator Terminal.
"""
import argparse
import ctypes
import json
import os
import re
import stat
import tempfile
import uuid
from pathlib import Path
import sys

MAX_STORED = 64 * 1024
MAX_EXPANDED = 128 * 1024


def decode(data):
    if len(data) > MAX_STORED:
        raise ValueError('health record exceeds stored limit')
    obj = json.loads(data)
    if not isinstance(obj, dict):
        raise ValueError('health record is not an object')
    if '_nickHealthFormat' not in obj:
        return obj
    if obj['_nickHealthFormat'] != 'zlib-json-v1':
        raise ValueError('unsupported health encoding')
    import base64
    size = obj.get('_nickHealthExpandedBytes')
    if type(size) is not int or not 0 < size <= MAX_EXPANDED:
        raise ValueError('invalid expanded size')
    packed = base64.b64decode(obj['_nickHealthPayload'], validate=True)
    if not packed:
        raise ValueError('empty packed payload')
    lib = ctypes.CDLL('/usr/lib/libcompression.dylib')
    run = lib.compression_decode_buffer
    run.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                    ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
    run.restype = ctypes.c_size_t
    output = ctypes.create_string_buffer(size + 1)
    written = run(output, len(output), packed, len(packed), None, 0x205)
    if written != size:
        raise ValueError('invalid or oversized expanded payload')
    health = json.loads(output.raw[:written])
    if not isinstance(health, dict) or '_nickHealthFormat' in health:
        raise ValueError('invalid expanded health object')
    for key, value in obj.items():
        if key not in ['_nickHealthFormat', '_nickHealthPayload', '_nickHealthExpandedBytes']:
            if key not in health or health[key] != value:
                raise ValueError('mismatched visible health fields')
    return health


def read_record(fixture=None):
    # Never open an arbitrary agent-supplied path with administrator access.
    # The normal target is fixed. Optional input is only a canonical UUID-named
    # disposable test file in the process's OS temporary directory.
    if fixture is None:
        directory = Path('/Library/Application Support/com.ehsanazish.nick')
        filename = 'extension_health.json'
    else:
        supplied = Path(fixture)
        directory = Path(tempfile.gettempdir()).resolve()
        if supplied.parent.resolve() != directory:
            raise ValueError('fixture must be in the OS temporary directory')
        match = re.fullmatch(r'NickHealthReader169-([0-9A-Fa-f-]{36})\.json', supplied.name)
        if match is None:
            raise ValueError('not a named disposable health fixture')
        filename = 'NickHealthReader169-' + str(uuid.UUID(match.group(1))).upper() + '.json'
        if filename != supplied.name:
            raise ValueError('fixture name must use a canonical UUID')
    parent = os.open(str(directory), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_STORED:
            raise ValueError('health input is not a bounded regular file')
        if fixture is not None and info.st_uid != os.getuid():
            raise ValueError('fixture is not owned by this user')
        return stream.read(MAX_STORED + 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture', nargs='?', help='reserved for UUID-named disposable tests in the OS temporary directory')
    args = parser.parse_args()
    try:
        print(json.dumps(decode(read_record(args.fixture)), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print('Could not read health: ' + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
