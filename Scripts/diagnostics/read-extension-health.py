#!/usr/bin/python3
"""Read legacy or packed Nick health JSON locally, with bounded expansion.

No settings, workload, profiler attachment, uploads or file writes. Root-owned
health files may require the user to run this from an administrator Terminal.
"""
import argparse
import ctypes
import json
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('path', nargs='?', default='/Library/Application Support/com.ehsanazish.nick/extension_health.json')
    args = parser.parse_args()
    try:
        with open(args.path, 'rb') as stream:
            data = stream.read(MAX_STORED + 1)
        print(json.dumps(decode(data), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print('Could not read health: ' + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
