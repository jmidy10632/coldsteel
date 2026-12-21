"""Functional lifecycle/interoperability checks, using public fixtures only."""
import argparse
from dataclasses import replace
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT.parent / 'ufn-python')]

from coldsteel_keyagile import Binding, KeyAgileSession, KeyHandle, UnknownKeyHandle, PROFILE
from coldsteel_keyagile.core import RECORD_HEADER, LIMIT64
from coldsteel_ufn import InvalidCiphertext

WORK = Path.cwd() / 'work/coldsteel-keyagile-tests'


def control_fields(*values):
    output = bytearray()
    for value in values:
        output.extend(len(value).to_bytes(4, 'big'))
        output.extend(value)
    return bytes(output)


def control_hkdf(secret, salt, info):
    extract = hmac.new(salt, secret, hashlib.sha384).digest()
    return hmac.new(extract, info + b'\x01', hashlib.sha384).digest()[:32]


class KeyAgileTests(unittest.TestCase):
    def setUp(self):
        self.secret = bytes(range(32))
        self.binding = Binding(b'public-fixture/v1', bytes(range(32)), b'alice', b'bob',
                               hashlib.sha384(b'public transcript fixture, not a real handshake').digest())
        self.alice = KeyAgileSession(self.secret, self.binding, 'initiator')
        self.bob = KeyAgileSession(self.secret, self.binding, 'responder')

    def tearDown(self):
        self.alice.close()
        self.bob.close()

    def pair(self, purpose='records', context=b'channel'):
        return (self.alice.create_handle(purpose, 'send', context),
                self.bob.create_handle(purpose, 'receive', context))

    def test_01_independent_hkdf_and_binding_encoding(self):
        domain = b'COLDSTEEL-KEYAGILE-UFN-v1'
        suite = b'COLDSTEEL-UFN-128-256-48-80-R64-v1'
        encoded = control_fields(domain, suite, b'public-fixture/v1', bytes(range(32)),
                                 b'alice', b'bob', self.binding.transcript_sha384)
        self.assertEqual(self.binding.encode(), encoded)
        salt = hashlib.sha384(control_fields(domain, b'session-salt', encoded)).digest()
        expected_root = control_hkdf(self.secret, salt, control_fields(domain, b'session-root', encoded))
        self.assertEqual(self.alice._root, expected_root)
        outgoing, incoming = self.pair()
        info = control_fields(domain, suite, b'object-key', encoded, bytes(8),
                              b'records', b'initiator-to-responder', b'channel')
        expected_key = control_hkdf(expected_root, bytes(8), info)
        self.assertEqual(self.alice._slots[outgoing.token].key, expected_key)
        self.assertEqual(self.bob._slots[incoming.token].key, expected_key)

    def test_02_directional_records_and_capabilities(self):
        outgoing, incoming = self.pair()
        record = self.alice.seal_record(outgoing, b'forward', (b'header',))
        self.assertEqual(self.bob.open_record(incoming, record, (b'header',)), b'forward')
        with self.assertRaises(PermissionError):
            self.bob.seal_record(incoming, b'unauthorized')
        with self.assertRaises(PermissionError):
            self.alice.open_record(outgoing, record)
        reverse = self.bob.create_handle('records', 'send', b'channel')
        receive = self.alice.create_handle('records', 'receive', b'channel')
        encoded = self.bob.seal_record(reverse, b'reverse')
        self.assertEqual(self.alice.open_record(receive, encoded), b'reverse')

    def test_03_order_replay_and_failure_does_not_advance(self):
        outgoing, incoming = self.pair()
        first = self.alice.seal_record(outgoing, b'zero', (b'aad',))
        second = self.alice.seal_record(outgoing, b'one', (b'aad',))
        with self.assertRaises(InvalidCiphertext):
            self.bob.open_record(incoming, second, (b'aad',))
        damaged = bytearray(first)
        damaged[-1] ^= 1
        with self.assertRaises(InvalidCiphertext):
            self.bob.open_record(incoming, damaged, (b'aad',))
        with self.assertRaises(InvalidCiphertext):
            self.bob.open_record(incoming, first, (b'wrong aad',))
        self.assertEqual(self.bob.open_record(incoming, first, (b'aad',)), b'zero')
        with self.assertRaises(InvalidCiphertext):
            self.bob.open_record(incoming, first, (b'aad',))
        self.assertEqual(self.bob.open_record(incoming, second, (b'aad',)), b'one')

    def test_04_context_and_external_binding_mismatch(self):
        outgoing = self.alice.create_handle('records', 'send', b'context one')
        wrong_context = self.bob.create_handle('records', 'receive', b'context two')
        encoded = self.alice.seal_record(outgoing, b'bound payload')
        with self.assertRaises(InvalidCiphertext):
            self.bob.open_record(wrong_context, encoded)
        other_binding = replace(self.binding, transcript_sha384=hashlib.sha384(b'different fixture').digest())
        other = KeyAgileSession(self.secret, other_binding, 'responder')
        try:
            incoming = other.create_handle('records', 'receive', b'context one')
            with self.assertRaises(InvalidCiphertext):
                other.open_record(incoming, encoded)
        finally:
            other.close()

    def test_05_revocation_rotation_and_close(self):
        outgoing, incoming = self.pair()
        with self.assertRaises(ValueError):
            self.alice.create_handle('records', 'send', b'channel')
        self.alice.revoke(outgoing)
        with self.assertRaises(UnknownKeyHandle):
            self.alice.seal_record(outgoing, b'revoked')
        with self.assertRaises(ValueError):
            self.alice.create_handle('records', 'send', b'channel')
        with self.assertRaises(ValueError):
            self.alice.rotate(2)
        self.alice.rotate(1)
        self.bob.rotate(1)
        with self.assertRaises(UnknownKeyHandle):
            self.bob.open_record(incoming, bytes(42))
        outgoing, incoming = self.pair()
        encoded = self.alice.seal_record(outgoing, b'next epoch')
        self.assertEqual(self.bob.open_record(incoming, encoded), b'next epoch')
        self.alice.close()
        with self.assertRaises(RuntimeError):
            self.alice.create_handle('records', 'send')

    def test_06_file_and_sector_adapters(self):
        WORK.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(prefix='adapters-', dir=WORK)
        folder = Path(temporary.name).resolve()
        assert folder.is_relative_to(WORK.resolve()) and folder != WORK.resolve()
        try:
            outgoing, incoming = self.pair('files', b'object one')
            source, encoded, restored = folder/'plain.bin', folder/'encoded.cs', folder/'restored.bin'
            source.write_bytes(bytes(range(256)) + b'last byte')
            self.alice.encrypt_file(outgoing, source, encoded)
            self.bob.decrypt_file(incoming, encoded, restored)
            self.assertEqual(restored.read_bytes(), source.read_bytes())
            with self.assertRaises(PermissionError):
                self.alice.seal_record(outgoing, b'wrong purpose')
            outgoing, incoming = self.pair('sectors', b'object one')
            volume, plaintext = bytes(range(16)), bytes(range(256)) * 2
            sector = self.alice.seal_sector(outgoing, volume, 7, 9, plaintext)
            self.assertEqual(self.bob.open_sector(incoming, volume, 7, 9, sector), plaintext)
            with self.assertRaises(InvalidCiphertext):
                self.bob.open_sector(incoming, volume, 7, 10, sector)
        finally:
            temporary.cleanup()

    def test_07_limits_and_record_header(self):
        with self.assertRaises(ValueError):
            KeyAgileSession(bytes(31), self.binding, 'initiator')
        with self.assertRaises(ValueError):
            replace(self.binding, session_id=b'short')
        with self.assertRaises(ValueError):
            replace(self.binding, responder_id=b'alice')
        with self.assertRaises(TypeError):
            self.alice.create_handle('records', 'send', 'text context')
        with self.assertRaises(ValueError):
            self.alice.create_handle('records', 'send', bytes(1025))
        with self.assertRaises(ValueError):
            self.alice.rotate(True)
        outgoing, incoming = self.pair()
        record = self.alice.seal_record(outgoing, b'')
        self.assertEqual(RECORD_HEADER.unpack(record[:26]), (b'CSKA0001', 1, 0, 0))
        bad = bytearray(record)
        bad[0] ^= 1
        with self.assertRaises(InvalidCiphertext):
            self.bob.open_record(incoming, bad)
        with self.assertRaises(InvalidCiphertext):
            self.bob.open_record(incoming, b'short')
        with self.assertRaises(UnknownKeyHandle):
            self.alice.seal_record(KeyHandle(bytes(16)), b'unknown')
        self.alice._slots[outgoing.token].sequence = LIMIT64
        with self.assertRaises(ValueError):
            self.alice.seal_record(outgoing, b'exhausted')
        bounded = KeyAgileSession(self.secret, self.binding, 'initiator', max_slots=1)
        try:
            first = bounded.create_handle('records', 'send', b'first')
            bounded.revoke(first)
            with self.assertRaises(ValueError):
                bounded.create_handle('records', 'send', b'second')
        finally:
            bounded.close()

    def test_08_offline_demo(self):
        done = subprocess.run([sys.executable, '-B', str(ROOT/'run.py'), 'demo'],
                              capture_output=True, text=True, check=True)
        data = json.loads(done.stdout)
        self.assertEqual(data['profile'], PROFILE)
        self.assertIn('no handshake', data['establishment'])
        for name in ('record_round_trip', 'replay_rejected', 'old_handle_rejected', 'epoch_one_round_trip'):
            self.assertTrue(data[name])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--work-dir', type=Path)
    parser.add_argument('--report', type=Path, default=ROOT/'tests/validation.json')
    args = parser.parse_args()
    global WORK
    if args.work_dir:
        WORK = args.work_dir.resolve()
    start = time.perf_counter()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(KeyAgileTests))
    report = {'profile': PROFILE, 'tests_run': result.testsRun, 'failures': len(result.failures),
              'errors': len(result.errors), 'passed': result.wasSuccessful(),
              'elapsed_seconds': round(time.perf_counter()-start, 3),
              'checks': ['Independent HMAC/SHA-384 HKDF and binding encoding',
                         'Bidirectional records and handle capabilities',
                         'Strict sequence/replay rejection and failed-open counter preservation',
                         'Context/transcript mismatch rejection',
                         'Revocation, duplicate-domain refusal, epoch rotation and close',
                         'File and sector adapter interoperability',
                         'Input/header/counter/slot limits', 'Offline CLI demo'],
              'source_sha256': {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in sorted(ROOT.rglob('*.py')) if '__pycache__' not in p.parts},
              'limitations': 'Functional prototype only. No authenticated establishment, KEM/signature implementation, persistent replay/epoch state, forward secrecy, zeroization, concurrency protection, independent cryptanalysis or production approval.'}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    raise SystemExit(main())
