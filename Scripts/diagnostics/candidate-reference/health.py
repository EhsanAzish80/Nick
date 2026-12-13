"""Bounded decoder for Nick's lossless Swift health-publication envelope."""
import base64
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from candidate_gate import no_duplicates

FORMAT = "_nickHealthFormat"
PAYLOAD = "_nickHealthPayload"
SIZE = "_nickHealthExpandedBytes"


def decode(data):
    if len(data) > 65536:
        raise ValueError("Stored health exceeds its publication limit")
    record = json.loads(data, object_pairs_hook=no_duplicates)
    if not isinstance(record, dict):
        raise ValueError("Health is not an object")
    if FORMAT not in record:
        return record
    if record[FORMAT] != "zlib-json-v1":
        raise ValueError("Unknown health encoding")
    size = record.get(SIZE)
    if type(size) is not int or not 0 < size <= 131072:
        raise ValueError("Invalid expanded health size")
    compressed = base64.b64decode(record[PAYLOAD], validate=True)
    decoder = zlib.decompressobj(wbits=-15)
    expanded = decoder.decompress(compressed, size + 1)
    if (len(expanded) != size or not decoder.eof or decoder.unused_data
            or decoder.unconsumed_tail):
        raise ValueError("Health envelope is truncated, oversized or has trailing data")
    health = json.loads(expanded, object_pairs_hook=no_duplicates)
    if not isinstance(health, dict) or FORMAT in health:
        raise ValueError("Invalid expanded health object")
    for key, value in record.items():
        if key not in (FORMAT, PAYLOAD, SIZE) and health.get(key) != value:
            raise ValueError("Visible health field does not match payload")
    return health


def expand_sample(record):
    """Also read observer metadata used by the initial preflight sensor."""
    raw = dict(record["health"])
    start = raw.pop("kernelProcessStart", record.get("kernelProcessStart"))
    serialized = json.dumps(raw, separators=(",", ":")).encode()
    if FORMAT in raw:
        result = decode(serialized)
    else:
        if len(serialized) > 131072:
            raise ValueError("Expanded observer health exceeds the publication limit")
        result = raw
    if start is None:
        raise ValueError("Missing observed kernel start identity")
    result["kernelProcessStart"] = start
    return result
