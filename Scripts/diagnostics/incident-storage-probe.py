#!/usr/bin/env python3
"""Disposable storage prototypes. Never opens Nick's stores or selects a backend."""
import argparse
import copy
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import sys
import tempfile
import time
import uuid

MAX_INPUT = 1024 * 1024
MAX_JOURNAL = 64 * MAX_INPUT
COLLECTIONS = ('incidents', 'dismissalTombstones', 'learnedReviewEntries')


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON field')
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError('Nonfinite JSON number')


def decode(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=reject_constant)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def key(*parts):
    return encode(parts).decode()


def records(snapshot):
    """Normalize incident/control records, retaining collection order explicitly."""
    if not isinstance(snapshot, dict) or type(snapshot.get('schemaVersion')) is not int or snapshot['schemaVersion'] != 1:
        raise ValueError('Only the current synthetic snapshot schema is supported')
    result = {key('meta', k): v for k, v in snapshot.items()
              if k not in COLLECTIONS + ('expectedCooldowns', 'networkIngestCursor')}
    for section in COLLECTIONS:
        rows = snapshot[section]
        if not isinstance(rows, list):
            raise ValueError('Collection must be an array')
        order = []
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError('Collection member must be an object')
            identity = (key(row['incidentKey'], row['alertDeduplicationKey'])
                        if section == 'dismissalTombstones' else row['id'])
            if not isinstance(identity, str) or identity in order:
                raise ValueError('Missing or duplicate record identity')
            order.append(identity)
            result[key('row', section, identity)] = row
        result[key('order', section)] = order
    cooldowns = snapshot['expectedCooldowns']
    if not isinstance(cooldowns, dict):
        raise ValueError('Cooldowns must be an object')
    result[key('container', 'cooldowns')] = True
    result.update({key('cooldown', k): v for k, v in cooldowns.items()})
    if 'networkIngestCursor' not in snapshot:
        result[key('cursor', 'presence')] = 'absent'
    elif snapshot['networkIngestCursor'] is None:
        result[key('cursor', 'presence')] = 'null'
    else:
        cursor = snapshot['networkIngestCursor']
        if not isinstance(cursor, dict) or not isinstance(cursor.get('deliveredEventIDs'), list):
            raise ValueError('Invalid cursor')
        ids = cursor['deliveredEventIDs']
        if any(not isinstance(i, str) for i in ids) or len(ids) != len(set(ids)):
            raise ValueError('Invalid cursor identities')
        result[key('cursor', 'presence')] = 'object'
        result[key('cursor', 'metadata')] = {k: v for k, v in cursor.items() if k != 'deliveredEventIDs'}
        result.update({key('cursor-id', i): True for i in ids})
    return decode(encode(result))


def snapshot(values):
    remaining = {tuple(decode(k)): v for k, v in values.items()}
    result = {}
    for k in list(remaining):
        if len(k) == 2 and k[0] == 'meta':
            result[k[1]] = remaining.pop(k)
    for section in COLLECTIONS:
        order = remaining.pop(('order', section))
        if not isinstance(order, list) or len(order) != len(set(order)):
            raise ValueError('Invalid collection order')
        result[section] = [remaining.pop(('row', section, identity)) for identity in order]
    if remaining.pop(('container', 'cooldowns')) is not True:
        raise ValueError('Invalid cooldown container')
    result['expectedCooldowns'] = {}
    for k in list(remaining):
        if len(k) == 2 and k[0] == 'cooldown':
            result['expectedCooldowns'][k[1]] = remaining.pop(k)
    presence = remaining.pop(('cursor', 'presence'))
    if presence == 'null':
        result['networkIngestCursor'] = None
    elif presence == 'object':
        cursor = remaining.pop(('cursor', 'metadata'))
        ids = []
        for k in list(remaining):
            if len(k) == 2 and k[0] == 'cursor-id':
                if remaining.pop(k) is not True:
                    raise ValueError('Invalid cursor member')
                ids.append(k[1])
        result['networkIngestCursor'] = dict(cursor, deliveredEventIDs=sorted(ids))
    elif presence != 'absent':
        raise ValueError('Invalid cursor presence')
    if remaining:
        raise ValueError('Unconsumed storage records')
    return result


def semantic(value):
    return snapshot(records(value))


def frame(body):
    return encode(dict(body=body, sha256=hashlib.sha256(encode(body)).hexdigest()))


def unframe(data):
    value = decode(data)
    if set(value) != {'body', 'sha256'} or value['sha256'] != hashlib.sha256(encode(value['body'])).hexdigest():
        raise ValueError('Damaged prototype record')
    if not isinstance(value['body'], dict):
        raise ValueError('Prototype body must be an object')
    return value['body']


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, data):
    fd, staging = tempfile.mkstemp(prefix='stage-', suffix=path.suffix, dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(staging, path)
        sync_directory(path.parent)
    finally:
        if os.path.exists(staging):
            os.unlink(staging)


class Conflict(ValueError):
    pass


class SnapshotPrototype:
    name = 'snapshot'

    def __init__(self, directory):
        self.path = Path(directory) / 'snapshot.json'
        self.encoded_payload_bytes = 0
        self.revision, self.values = self.read()

    def read(self):
        if not self.path.exists():
            return 0, {}
        if self.path.stat().st_size > 4 * MAX_INPUT:
            raise ValueError('Prototype snapshot exceeds bound')
        value = unframe(self.path.read_bytes())
        if value['kind'] != 'snapshot' or type(value['revision']) is not int or value['revision'] < 0:
            raise ValueError('Invalid prototype snapshot')
        return value['revision'], value['records']

    def commit(self, values, expected):
        if expected != self.revision:
            raise Conflict('Stale revision')
        data = frame(dict(kind='snapshot', revision=self.revision + 1, records=values))
        self.encoded_payload_bytes += len(data)
        atomic(self.path, data)
        self.revision, self.values = self.read()
        return self.revision

    def checkpoint(self):
        pass

    def close(self):
        pass


class JournalPrototype:
    name = 'delta-journal'

    def __init__(self, directory):
        self.path = Path(directory) / 'journal.jsonl'
        self.encoded_payload_bytes = 0
        if not self.path.exists():
            with self.path.open('xb') as stream:
                stream.flush()
                os.fsync(stream.fileno())
            sync_directory(self.path.parent)
        self.revision, self.values = self.read(repair=True)

    def read(self, repair=False):
        if self.path.stat().st_size > MAX_JOURNAL:
            raise ValueError('Prototype journal exceeds bound')
        data = self.path.read_bytes()
        revision, values, valid_end = 0, {}, 0
        for line in data.splitlines(keepends=True):
            if not line.endswith(b'\n'):
                break  # Only an incomplete final frame is recoverable.
            item = unframe(line)
            if (set(item) == {'kind', 'revision', 'records'} and item['kind'] == 'checkpoint' and valid_end == 0):
                revision, values = item['revision'], item['records']
                if type(revision) is not int or revision < 0:
                    raise ValueError('Invalid checkpoint revision')
            elif (set(item) == {'kind', 'expected', 'revision', 'set', 'remove'} and item['kind'] == 'delta'
                  and type(item['expected']) is int and type(item['revision']) is int
                  and item['expected'] == revision and item['revision'] == revision + 1
                  and isinstance(item['set'], dict) and isinstance(item['remove'], list)
                  and all(isinstance(k, str) for k in item['remove'])
                  and len(item['remove']) == len(set(item['remove']))
                  and not set(item['remove']).intersection(item['set'])):
                for identity in item['remove']:
                    if identity not in values:
                        raise ValueError('Removal of an absent record')
                    del values[identity]
                values.update(item['set'])
                revision = item['revision']
            else:
                raise ValueError('Prototype journal revision gap')
            valid_end += len(line)
        if repair and valid_end != len(data):
            with self.path.open('r+b') as stream:
                stream.truncate(valid_end)
                stream.flush()
                os.fsync(stream.fileno())
        return revision, values

    def commit(self, values, expected):
        if expected != self.revision:
            raise Conflict('Stale revision')
        changed = {k: v for k, v in values.items() if k not in self.values or encode(self.values[k]) != encode(v)}
        removed = sorted(set(self.values) - set(values))
        data = frame(dict(kind='delta', expected=expected, revision=expected + 1, set=changed, remove=removed)) + b'\n'
        if self.path.stat().st_size + len(data) > MAX_JOURNAL:
            raise ValueError('Prototype journal exceeds bound')
        self.encoded_payload_bytes += len(data)
        with self.path.open('ab') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        self.revision, self.values = expected + 1, decode(encode(values))
        return self.revision

    def checkpoint(self):
        data = frame(dict(kind='checkpoint', revision=self.revision, records=self.values)) + b'\n'
        self.encoded_payload_bytes += len(data)
        atomic(self.path, data)

    def close(self):
        pass


class SQLitePrototype:
    name = 'sqlite'

    def __init__(self, directory):
        self.path = Path(directory) / 'store.sqlite'
        self.encoded_payload_bytes = 0
        self.connection = sqlite3.connect(self.path, isolation_level=None, timeout=2)
        if self.connection.execute('PRAGMA journal_mode=WAL').fetchone()[0] != 'wal':
            raise ValueError('WAL mode unavailable')
        self.connection.execute('PRAGMA synchronous=FULL')
        self.connection.execute('PRAGMA wal_autocheckpoint=0')
        self.connection.execute('CREATE TABLE IF NOT EXISTS records (identity TEXT PRIMARY KEY, value BLOB NOT NULL)')
        self.connection.execute('CREATE TABLE IF NOT EXISTS metadata (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL)')
        self.connection.execute('INSERT OR IGNORE INTO metadata VALUES (1, 0)')
        self.revision, self.values = self.read()

    def read(self):
        revision = self.connection.execute('SELECT revision FROM metadata WHERE id=1').fetchone()[0]
        values = {k: decode(v) for k, v in self.connection.execute('SELECT identity,value FROM records')}
        return revision, values

    def commit(self, values, expected):
        self.connection.execute('BEGIN IMMEDIATE')
        try:
            revision, previous = self.read()
            if revision != expected:
                raise Conflict('Stale revision')
            for identity in sorted(set(previous) - set(values)):
                self.encoded_payload_bytes += len(identity.encode())
                self.connection.execute('DELETE FROM records WHERE identity=?', (identity,))
            for identity, value in values.items():
                if identity not in previous or encode(previous[identity]) != encode(value):
                    blob = encode(value)
                    self.encoded_payload_bytes += len(identity.encode()) + len(blob)
                    self.connection.execute('INSERT INTO records VALUES (?,?) ON CONFLICT(identity) DO UPDATE SET value=excluded.value', (identity, blob))
            self.connection.execute('UPDATE metadata SET revision=? WHERE id=1', (revision + 1,))
            self.connection.execute('COMMIT')
        except BaseException:
            if self.connection.in_transaction:
                self.connection.execute('ROLLBACK')
            raise
        self.revision, self.values = self.read()
        return self.revision

    def checkpoint(self):
        if self.connection.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0] != 0:
            raise ValueError('SQLite checkpoint remained busy')

    def close(self):
        self.connection.close()


BACKENDS = (SnapshotPrototype, JournalPrototype, SQLitePrototype)


def own_written_bytes():
    if sys.platform != 'darwin':
        return None
    class Usage(ctypes.Structure):
        _fields_ = [('uuid', ctypes.c_uint8 * 16)] + [('field' + str(i), ctypes.c_uint64) for i in range(18)]
    library = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True)
    library.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    library.proc_pid_rusage.restype = ctypes.c_int
    usage = Usage()
    if library.proc_pid_rusage(os.getpid(), 2, ctypes.byref(usage)) != 0:
        return None
    return usage.field17  # rusage_info_v2.ri_diskio_byteswritten, SDK-defined offset.


def run_backend(backend, directory, inputs, collect_states=True, disk_floor=False):
    directory.mkdir(mode=0o700)
    before = own_written_bytes()
    began = time.monotonic()
    store = backend(directory)
    states, peak = [], 0
    encoded_bytes, commits, expected = 0, 0, None
    try:
        for revision, value in enumerate(inputs):
            if disk_floor and shutil.disk_usage(directory).free < 50 * 1024**3:
                raise ValueError('Stopped at the 50 GiB disk floor')
            store.commit(records(value), revision)
            actual_revision, loaded = store.read()
            restored = snapshot(loaded)
            expected = semantic(value)
            commits = revision + 1
            if actual_revision != commits or encode(expected) != encode(restored):
                raise ValueError('Prototype lost state')
            if collect_states:
                states.append(restored)
            peak = max(peak, sum(p.stat().st_size for p in directory.iterdir() if p.is_file()))
        if commits == 0:
            raise ValueError("Empty prototype workload")
        store.checkpoint()
        encoded_bytes = store.encoded_payload_bytes
    finally:
        store.close()
    # A new reader must recover the acknowledged final state after checkpoint.
    reopened = backend(directory)
    try:
        revision, loaded = reopened.read()
        if revision != commits or encode(snapshot(loaded)) != encode(expected):
            raise ValueError('Reopen lost acknowledged state')
    finally:
        reopened.close()
    elapsed = time.monotonic() - began
    after = own_written_bytes()
    delta = after - before if before is not None and after is not None and after >= before else None
    return dict(backend=backend.name, states=states, metrics=dict(commits=commits,
        encoded_payload_bytes=encoded_bytes, process_disk_write_bytes=delta,
        logical_file_bytes_peak=peak, final_file_bytes=sum(p.stat().st_size for p in directory.iterdir() if p.is_file()),
        elapsed_seconds=elapsed), final_snapshot_sha256=hashlib.sha256(encode(expected)).hexdigest())


def expand(base, count):
    value = copy.deepcopy(base)
    if not value['incidents'] or len(value['incidents']) > count:
        raise ValueError('Need a nonempty fixture no larger than selected entry count')
    original = list(value['incidents'])
    for index in range(len(original), count):
        row = copy.deepcopy(original[index % len(original)])
        row['id'] = str(uuid.uuid5(uuid.NAMESPACE_URL, 'nick-storage-probe/incident/' + str(index))).upper()
        row['key'] = 'fixture.expanded.' + str(index)
        row['alert']['id'] = str(uuid.uuid5(uuid.NAMESPACE_URL, 'nick-storage-probe/alert/' + str(index))).upper()
        image_ids = {}
        for number, evidence in enumerate(row['evidence']):
            new_id = str(uuid.uuid5(uuid.NAMESPACE_URL, 'nick-storage-probe/evidence/' + str(index) + '/' + str(number))).upper()
            image_ids[evidence['id']] = new_id
            evidence['id'] = new_id
            evidence['ruleID'] = 'fixture.expanded.' + str(index)
            evidence.setdefault('metadata', {})['rule'] = evidence['ruleID']
        for number, signal in enumerate(row['alert'].get('contributingSignals', [])):
            signal['id'] = image_ids.get(signal['id'], str(uuid.uuid5(uuid.NAMESPACE_URL, 'nick-storage-probe/signal/' + str(index) + '/' + str(number))).upper())
            signal.setdefault('metadata', {})['rule'] = 'fixture.expanded.' + str(index)
        value['incidents'].append(row)
    if len(encode(value)) > MAX_INPUT:
        raise ValueError('Expanded prototype snapshot exceeds bound')
    return value


def workload(base, count, operations):
    current = expand(base, count)
    yield copy.deepcopy(current)
    for index in range(operations):
        row = current['incidents'][index % count]
        row['lastNotifiedAt'] = 2_000_000_000 + index
        # Include a second control writer rather than only easy incident updates.
        if current.get('networkIngestCursor') is not None:
            ids = current['networkIngestCursor']['deliveredEventIDs']
            ids.append(str(uuid.uuid5(uuid.NAMESPACE_URL, 'nick-storage-probe/cursor/' + str(index))).upper())
        yield copy.deepcopy(current)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--roundtrip', action='store_true')
    mode.add_argument('--benchmark', action='store_true')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--entries', type=int, default=100)
    parser.add_argument('--operations', type=int, default=100)
    args = parser.parse_args()
    data = sys.stdin.buffer.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        parser.error('Synthetic input exceeds bound')
    request = decode(data)
    if (not isinstance(request, dict) or type(request.get('schema')) is not int
            or request['schema'] != 1 or request.get('syntheticFixtureOnly') is not True):
        parser.error('Only explicitly synthetic fixture input is accepted')
    inputs = request['snapshots']
    if not isinstance(inputs, list) or not 1 <= len(inputs) <= 10:
        parser.error('Supply one to ten synthetic snapshots')
    for value in inputs:
        records(value)
    os.umask(0o077)
    if args.roundtrip:
        if args.output is not None:
            parser.error('Roundtrip mode uses only its disposable managed temporary directory')
        with tempfile.TemporaryDirectory(prefix='NickStoragePrototype-') as directory:
            results = [run_backend(backend, Path(directory) / backend.name, inputs) for backend in BACKENDS]
        print(encode(dict(schema=1, results=results, publication_authorized=False)).decode())
        return
    scratch = Path('/Volumes/Lacie/AI-Scratch/codex')
    if (args.output is None or not args.output.is_absolute() or '..' in args.output.parts
            or not args.output.is_relative_to(scratch) or args.output == scratch
            or not Path('/Volumes/Lacie').is_mount() or args.output.resolve() != args.output
            or shutil.disk_usage(scratch).free < 50 * 1024**3
            or not len(inputs[0]['incidents']) <= args.entries <= 100 or not 1 <= args.operations <= 200):
        parser.error('Benchmark needs fresh canonical LaCie scratch output, 50 GiB headroom and bounded workload')
    args.output.mkdir(mode=0o700)
    base = inputs[0]
    results = [run_backend(backend, args.output / backend.name, workload(base, args.entries, args.operations), False, True) for backend in BACKENDS]
    report = dict(schema=1, classification='disposable-prototypes-not-a-production-gate',
        producer_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), input_sha256=hashlib.sha256(data).hexdigest(),
        entries=args.entries, mutations=args.operations, sqlite_version=sqlite3.sqlite_version,
        macos_version=platform.mac_ver()[0], results=results, backend_selected=False, publication_authorized=False)
    (args.output / 'report.json').write_bytes(encode(report) + b'\n')
    lines = ['# Disposable storage-format comparison', '',
        'Synthetic prototype input only. No production backend is selected.', '',
        'Entries: ' + str(args.entries) + '; mutations: ' + str(args.operations) + '.', '',
        '| Prototype | Commits | Process kernel write bytes | Encoded payload bytes | Peak logical file bytes |',
        '|---|---:|---:|---:|---:|']
    for result in results:
        metrics = result['metrics']
        observed = metrics['process_disk_write_bytes']
        lines.append('| ' + result['backend'] + ' | ' + str(metrics['commits']) + ' | '
            + ('Unavailable' if observed is None else str(observed)) + ' | '
            + str(metrics['encoded_payload_bytes']) + ' | ' + str(metrics['logical_file_bytes_peak']) + ' |')
    lines += ['', 'Includes initialization, successful commits, final checkpoint, close and reopen.',
        'Kernel counters belong to this disposable process; logical/encoded bytes are different measures.',
        'These are three prototypes, not measurements of Nick’s current Swift store or an installed candidate.',
        'Elapsed time is uncalibrated. No 24-hour write budget or performance gate is evaluated.',
        'Synchronization-before-acknowledgement is tested; physical power-loss behavior is not established.',
        'Snapshot/journal writers are serialized prototypes without a production multi-process locking protocol.',
        'Authorization, migration, compaction interruption, disk-full handling and installed soak remain separate gates.']
    (args.output / 'REPORT.md').write_text('\n'.join(lines) + '\n')
    print('Prototype comparison:', args.output / 'report.json')


if __name__ == '__main__':
    main()
