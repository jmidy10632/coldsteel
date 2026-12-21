# SPDX-License-Identifier: Apache-2.0
"""Synthetic CPU/GPU file composition through opaque storage and owned loopback."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import argparse, hashlib, json, queue, sys, time, unittest

from performance_support import KEY, REFERENCE, fixture, metadata, sha, work_area
from sustain_gpu_parallel import session, check_session
from coldsteel_ufn import InvalidCiphertext
from coldsteel_ufn.storage import encrypt_file, decrypt_file

PRIVACY = REFERENCE.parents[1]/'obfuscation/python'
sys.path.insert(0, str(PRIVACY))
from coldsteel_privacy.common import PrivacyError
from coldsteel_privacy.demo import fixture_credentials, exchange
from coldsteel_privacy.files import seal_file, open_file, encoded_size
from coldsteel_privacy.obfs4 import HelperBinary, receive_obfs4_one, send_obfs4_file

OUTER_KEY = fixture(b'delivery-separate-public-outer-key', 32)
BINDING = b'COLDSTEEL-controlled-delivery-v08'
BACKENDS = ('native-parallel', 'gpu-parallel')


class DeliveryTests(unittest.TestCase):
    rows = []
    negatives = []
    counter = 0

    def folder(self):
        type(self).counter += 1
        path = self.base/('case-' + str(self.counter))
        path.mkdir(exist_ok=False)
        return path

    def object(self, folder, backend, size):
        source, inner = folder/'plain', folder/'inner'
        source.write_bytes(fixture(f'delivery-{size}'.encode(), size))
        with session(backend, 'file', self.profile) as engine:
            encrypt_file(source, inner, KEY, chunk_size=65536, backend=engine)
            stats = check_session(engine)
        self.assertTrue(engine.closed)
        return source, inner, stats

    def recover(self, source, inner, folder, producer):
        other = BACKENDS[1 - BACKENDS.index(producer)]
        restored = folder/'restored'
        with session(other, 'file', self.profile) as engine:
            decrypt_file(inner, restored, KEY, backend=engine)
            stats = check_session(engine)
        self.assertTrue(engine.closed)
        self.assertEqual(restored.read_bytes(), source.read_bytes())
        return other, stats

    def case(self, backend, size, route, *, control=False):
        folder = self.folder()
        source, inner, seal_stats = self.object(folder, backend, size)
        wire_source = inner
        wrapped_info = None
        if route != 'direct-tls':
            wire_source = folder/'opaque'
            wrapped_info = seal_file(inner, wire_source, OUTER_KEY, BINDING)
            self.assertEqual(wire_source.stat().st_size, encoded_size(inner.stat().st_size))
        received = wire_source
        network = None
        if route in ('direct-tls', 'opaque-tls'):
            received = folder/'received'
            network = exchange(wire_source, received, *self.credentials, context=BINDING, interval_seconds=0)
            self.assertEqual(received.read_bytes(), wire_source.read_bytes())
        elif route == 'opaque-obfs4-tls':
            received = folder/'received'
            ready = queue.Queue()
            receiver = self.control if control else self.helper
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(receive_obfs4_one, received, self.credentials[1], receiver,
                    folder/'receiver-state', ready=ready.put, timeout_seconds=10, context=BINDING)
                bridge = ready.get(timeout=12)
                sent = send_obfs4_file(wire_source, self.credentials[0], self.helper, folder/'sender-state',
                    bridge, context=BINDING, interval_seconds=0, timeout_seconds=10)
                got = pending.result(timeout=15)
            self.assertEqual(received.read_bytes(), wire_source.read_bytes())
            network = dict(sent=sent, received=got, pairing='lyrebird-to-obfs4proxy' if control else 'lyrebird-to-lyrebird')
        unwrapped = received
        if route != 'direct-tls':
            unwrapped = folder/'unwrapped'
            open_file(received, unwrapped, OUTER_KEY, BINDING)
            self.assertEqual(unwrapped.read_bytes(), inner.read_bytes())
        consumer, open_stats = self.recover(source, unwrapped, folder, backend)
        self.assertFalse(list(folder.glob('.privacy-*.tmp')))
        self.assertFalse(list(folder.glob('.coldsteel-*.tmp')))
        self.rows.append(dict(passed=True, producer=backend, consumer=consumer, route=route,
            plaintext_bytes=size, inner_bytes=inner.stat().st_size, delivered_bytes=received.stat().st_size,
            plaintext_sha256=sha(source), separate_outer_key=True, wrapping=wrapped_info, network=network,
            seal_stats=seal_stats, open_stats=open_stats))

    def test_01_opaque_storage_both_backends(self):
        for backend in BACKENDS:
            for size in (0, 513, 65537, 1048576):
                with self.subTest(backend=backend, size=size):
                    self.case(backend, size, 'opaque-file')

    def test_02_direct_authenticated_tls_both_backends(self):
        for backend in BACKENDS:
            for size in (0, 513, 65537):
                with self.subTest(backend=backend, size=size):
                    self.case(backend, size, 'direct-tls')

    def test_03_opaque_authenticated_tls_both_backends(self):
        for backend in BACKENDS:
            for size in (0, 513, 65537):
                with self.subTest(backend=backend, size=size):
                    self.case(backend, size, 'opaque-tls')

    def test_04_stock_obfs4_interoperability_both_backends(self):
        for backend in BACKENDS:
            for size in (513, 65537):
                for control in (False, True):
                    with self.subTest(backend=backend, size=size, control=control):
                        self.case(backend, size, 'opaque-obfs4-tls', control=control)

    def test_05_layer_failures_never_publish_plaintext(self):
        for backend in BACKENDS:
            folder = self.folder()
            source, inner, _ = self.object(folder, backend, 65537)
            opaque = folder/'opaque'
            seal_file(inner, opaque, OUTER_KEY, BINDING)
            original = opaque.read_bytes()
            for label, blob, key, context in (
                ('outer-final-tag', original[:-1] + bytes([original[-1] ^ 1]), OUTER_KEY, BINDING),
                ('wrong-outer-key', original, bytes(reversed(OUTER_KEY)), BINDING),
                ('wrong-context', original, OUTER_KEY, BINDING+b'/wrong'),
                ('truncated-outer', original[:-1], OUTER_KEY, BINDING),
                ('trailing-outer', original+b'x', OUTER_KEY, BINDING)):
                bad, dest = folder/(label+'.input'), folder/(label+'.out')
                bad.write_bytes(blob)
                with self.assertRaises(PrivacyError):
                    open_file(bad, dest, key, context)
                self.assertFalse(dest.exists())
                self.assertFalse(list(folder.glob('.privacy-*.tmp')))
                self.negatives.append(dict(producer=backend, case=label, rejected=True, destination_absent=True))
            bad_inner = folder/'bad-inner'
            data = inner.read_bytes()
            bad_inner.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            valid_outer, unwrapped, dest = folder/'valid-outer', folder/'unwrapped-bad', folder/'preserved'
            seal_file(bad_inner, valid_outer, OUTER_KEY, BINDING)
            open_file(valid_outer, unwrapped, OUTER_KEY, BINDING)
            dest.write_bytes(b'preserve existing destination')
            with session(backend, 'file', self.profile) as engine:
                with self.assertRaises(InvalidCiphertext):
                    decrypt_file(unwrapped, dest, KEY, overwrite=True, backend=engine)
                check_session(engine)
            self.assertEqual(dest.read_bytes(), b'preserve existing destination')
            self.assertFalse(list(folder.glob('.coldsteel-*.tmp')))
            self.negatives.append(dict(producer=backend, case='valid-outer-bad-inner-completion',
                rejected=True, destination_preserved=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profiles', type=Path, required=True)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--helper', type=Path, required=True)
    parser.add_argument('--helper-sha256', required=True)
    parser.add_argument('--control-helper', type=Path, required=True)
    parser.add_argument('--control-sha256', required=True)
    args = parser.parse_args()
    if args.report.exists():
        raise FileExistsError(args.report)
    from performance_support import verify_runtime
    profile = json.loads(args.profiles.read_text())
    verify_runtime(profile['host']['runtime_source_sha256'])
    helper = HelperBinary(args.helper.resolve(), args.helper_sha256)
    control = HelperBinary(args.control_helper.resolve(), args.control_sha256)
    helper.verified_path();control.verified_path()
    assert OUTER_KEY != KEY
    start = time.perf_counter()
    with work_area(args.work_dir) as base:
        DeliveryTests.base = base
        DeliveryTests.profile = profile
        DeliveryTests.credentials = fixture_credentials(base/'ephemeral-credentials')
        DeliveryTests.helper, DeliveryTests.control = helper, control
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(DeliveryTests))
    report = dict(passed=result.wasSuccessful(), tests_run=result.testsRun, errors=len(result.errors), failures=len(result.failures),
        recorded_at_utc=datetime.now(timezone.utc).isoformat(), elapsed_seconds=time.perf_counter()-start, **metadata(),
        profile_sha256=sha(args.profiles), rows=DeliveryTests.rows, negative_checks=DeliveryTests.negatives,
        helper_sha256=helper.sha256.lower(), control_helper_sha256=control.sha256.lower(),
        benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (Path(__file__), Path(__file__).with_name('performance_support.py'), Path(__file__).with_name('sustain_gpu_parallel.py'))},
        privacy_source_sha256={p.relative_to(PRIVACY).as_posix():sha(p) for p in sorted((PRIVACY/'coldsteel_privacy').glob('*.py'))},
        scope='Functional composition, synthetic fixtures and owned loopback only; no performance or exposure certification',
        ephemeral_credentials_removed=True, public_network_used=False, cryptanalysis_performed=False)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x', encoding='utf-8', newline='\n') as out:
        json.dump(report, out, indent=2);out.write('\n')
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
