"""Bounded functional and exposure tests. No cryptanalytic search is performed."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from coldsteel_privacy import files, network
from coldsteel_privacy.common import (CELL_BYTES, MAX_BYTES, Pacer, PrivacyError,
    bucket_cells, context_hash, pad_cell, private_output)
from coldsteel_privacy.demo import external_work_directory, fixture_credentials
from coldsteel_privacy.measure import run_measurements
import nacl.bindings as sodium

BASE = None
EXPOSURE_REPORT = None
EXPOSURES = None


class Cases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.group = tempfile.TemporaryDirectory(prefix=cls.__name__+'-', dir=BASE)
        cls.root = Path(cls.group.name).resolve()
        assert cls.root.is_relative_to(BASE) and cls.root != BASE

    @classmethod
    def tearDownClass(cls):
        assert cls.root.is_relative_to(BASE) and cls.root != BASE
        cls.group.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='case-', dir=self.root)
        self.folder = Path(self.temp.name).resolve()
        assert self.folder.is_relative_to(self.root)
        self.key, self.context = os.urandom(32), b'controlled-test/object-v1'

    def tearDown(self):
        assert self.folder.is_relative_to(self.root) and self.folder != self.root
        self.temp.cleanup()

    def write(self, name, content):
        path = self.folder/name
        path.write_bytes(content)
        return path

    def encoded(self, content=b'COLDSTEEL functional privacy fixture'*200):
        source = self.write('source.bin', content)
        target = self.folder/'opaque.bin'
        files.seal_file(source, target, self.key, self.context)
        return source, target

    def rejected_object(self, data, key=None, context=None):
        source = self.write('invalid.bin', data)
        target = self.folder/'unreleased.bin'
        with self.assertRaises(PrivacyError):
            files.open_file(source, target, self.key if key is None else key,
                            self.context if context is None else context)
        self.assertFalse(target.exists())
        self.assertEqual(list(self.folder.glob('.privacy-*.tmp')), [])


class FileTests(Cases):
    def test_boundaries_and_bucket_sizes(self):
        for length in (0, 1, 4095, 4096, 4097, 8192, 8193, 16384):
            with self.subTest(length=length):
                data = os.urandom(length)
                source = self.write(f'{length}.source', data)
                encoded, opened = self.folder/f'{length}.opaque', self.folder/f'{length}.opened'
                files.seal_file(source, encoded, self.key, self.context)
                files.open_file(encoded, opened, self.key, self.context)
                self.assertEqual(opened.read_bytes(), data)
                self.assertEqual(encoded.stat().st_size, files.encoded_size(length))
        sizes = [(self.folder/f'{length}.opaque').stat().st_size for length in (0, 1, 4095, 4096)]
        self.assertEqual(sizes, [8250]*4)

    def test_native_secretstream_api_interoperability(self):
        source, encoded = self.encoded()
        data = encoded.read_bytes()
        state = sodium.crypto_secretstream_xchacha20poly1305_state()
        sodium.crypto_secretstream_xchacha20poly1305_init_pull(state, data[:24], self.key)
        messages = []
        for index, start in enumerate(range(24, len(data), files.RECORD_BYTES)):
            ad = files.PROFILE.encode('ascii') + context_hash(self.context) + index.to_bytes(8, 'big')
            message, tag = sodium.crypto_secretstream_xchacha20poly1305_pull(state, data[start:start+files.RECORD_BYTES], ad)
            messages.append((message, tag))
        self.assertEqual(messages[-1][1], files.FINAL)
        self.assertEqual(b''.join(message for message, _ in messages[1:])[:source.stat().st_size], source.read_bytes())

    def test_fresh_headers_and_no_clear_application_markers(self):
        marker = b'COLDSTEEL-PRIVACY-CANARY-DO-NOT-EXPOSE'
        source, encoded = self.encoded(marker*10)
        second = self.folder/'second.opaque'
        files.seal_file(source, second, self.key, self.context)
        self.assertNotEqual(encoded.read_bytes()[:24], second.read_bytes()[:24])
        self.assertNotIn(marker, encoded.read_bytes())
        self.assertNotIn(source.name.encode(), encoded.read_bytes())
        self.assertEqual(encoded.stat().st_size, second.stat().st_size)

    def test_wrong_key_and_context_release_nothing(self):
        _, encoded = self.encoded()
        self.rejected_object(encoded.read_bytes(), key=os.urandom(32))
        self.rejected_object(encoded.read_bytes(), context=b'other-object')

    def test_changed_header_manifest_and_data_rejected(self):
        _, encoded = self.encoded()
        for position in (0, 24, 24+files.RECORD_BYTES, encoded.stat().st_size-1):
            with self.subTest(position=position):
                damaged = bytearray(encoded.read_bytes())
                damaged[position] ^= 1
                self.rejected_object(damaged)

    def test_truncation_and_trailing_data_rejected(self):
        _, encoded = self.encoded()
        data = encoded.read_bytes()
        for cut in (0, 23, 24, 25, len(data)-1, len(data)-files.RECORD_BYTES):
            with self.subTest(cut=cut):
                self.rejected_object(data[:cut])
        self.rejected_object(data + b'\0')

    def test_reordered_and_cross_stream_records_rejected(self):
        source, encoded = self.encoded(b'A'*9000)
        data = encoded.read_bytes()
        offset, step = 24+files.RECORD_BYTES, files.RECORD_BYTES
        reordered = data[:offset] + data[offset+step:offset+2*step] + data[offset:offset+step] + data[offset+2*step:]
        self.rejected_object(reordered)
        other = self.folder/'other.opaque'
        files.seal_file(source, other, self.key, self.context)
        self.rejected_object(data[:offset] + other.read_bytes()[offset:])

    def test_authenticated_malformed_manifest_and_final_tag_rejected(self):
        def object_bytes(size=0, magic=files.MAGIC, manifest_tag=files.MESSAGE, data_tag=files.FINAL):
            binding = context_hash(self.context)
            state = sodium.crypto_secretstream_xchacha20poly1305_state()
            header = sodium.crypto_secretstream_xchacha20poly1305_init_push(state, self.key)
            manifest = pad_cell(files.MANIFEST.pack(magic, size, binding))
            return header + sodium.crypto_secretstream_xchacha20poly1305_push(state, manifest, files._ad(binding, 0), manifest_tag) + sodium.crypto_secretstream_xchacha20poly1305_push(state, pad_cell(b''), files._ad(binding, 1), data_tag)
        for options in ({'size':MAX_BYTES+1}, {'magic':b'WRONG001'}, {'manifest_tag':files.FINAL}, {'data_tag':files.MESSAGE}):
            with self.subTest(options=options):
                self.rejected_object(object_bytes(**options))

    def test_key_context_and_work_limits(self):
        source = self.write('source', b'test')
        for key in (b'', b'0'*31, b'0'*33, 'x'*32):
            with self.assertRaises(ValueError):
                files.seal_file(source, self.folder/'out', key)
        with self.assertRaises(ValueError):
            files.seal_file(source, self.folder/'out', self.key, b'x'*1025)
        for length in (-1, True, MAX_BYTES+1):
            with self.assertRaises(PrivacyError):
                bucket_cells(length)
        self.assertFalse((self.folder/'out').exists())

    def test_no_overwrite_or_in_place_replacement(self):
        source, encoded = self.encoded()
        original = source.read_bytes()
        with self.assertRaises(FileExistsError):
            files.seal_file(source, encoded, self.key, self.context)
        with self.assertRaises(FileExistsError):
            files.seal_file(source, source, self.key, self.context)
        with self.assertRaises(FileExistsError):
            files.open_file(encoded, source, self.key, self.context)
        self.assertEqual(source.read_bytes(), original)

    def test_destination_created_during_staging_is_preserved(self):
        destination = self.folder/'raced.bin'
        with self.assertRaises(FileExistsError):
            with private_output(destination) as writer:
                writer.write(b'pending private output')
                destination.write_bytes(b'existing output')
        self.assertEqual(destination.read_bytes(), b'existing output')
        self.assertEqual(list(self.folder.glob('.privacy-*.tmp')), [])

    def test_cli_keygen_wrap_unwrap_and_failure_reporting(self):
        cli = HERE/'run.py'
        def run(*arguments):
            return subprocess.run([sys.executable, '-B', str(cli), *map(str, arguments)], capture_output=True, text=True, timeout=10)
        key = self.folder/'outer.key'
        self.assertEqual(run('keygen', key).returncode, 0)
        self.assertEqual(key.stat().st_size, 32)
        self.assertNotEqual(run('keygen', key).returncode, 0)
        source = self.write('cli-source.bin', b'CLI roundtrip')
        encoded, decoded = self.folder/'cli.opaque', self.folder/'cli.opened'
        self.assertEqual(run('wrap','--key-file',key,source,encoded).returncode, 0)
        self.assertEqual(run('unwrap','--key-file',key,encoded,decoded).returncode, 0)
        self.assertEqual(decoded.read_bytes(), source.read_bytes())
        badkey = self.write('wrong.key', os.urandom(32))
        failed = run('unwrap','--key-file',badkey,encoded,self.folder/'never.bin')
        self.assertEqual(failed.returncode, 1)
        self.assertNotIn('Traceback', failed.stderr)
        self.assertNotIn(badkey.read_bytes().hex(), failed.stderr)


class PacingTests(Cases):
    def test_minimum_spacing_and_no_catch_up(self):
        now, writes = [0.0], []
        def sleep(delay): now[0] += delay
        def writer(data):
            writes.append(now[0])
            now[0] += 0.25
        pacer = Pacer(0.1, clock=lambda:now[0], sleeper=sleep)
        for _ in range(3): pacer.send(writer, b'cell')
        self.assertAlmostEqual(writes[1]-writes[0], 0.35)
        self.assertAlmostEqual(writes[2]-writes[1], 0.35)

    def test_invalid_intervals(self):
        for interval in (-1, math.nan, math.inf, 1.01, True, 'fast'):
            with self.assertRaises(ValueError): Pacer(interval)


class NetworkTests(Cases):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.client, cls.server = fixture_credentials(cls.root/'credentials')
        cls.other_client, cls.other_server = fixture_credentials(cls.root/'other-credentials')

    def attempt(self, content=b'COLDSTEEL-PRIVACY-CANARY-DO-NOT-EXPOSE'*200,
                client=None, server=None, receive_context=None, custom_sender=None,
                timeout=2, existing=False):
        source = self.write('network-source.bin', content)
        destination = self.folder/'received.bin'
        if existing: destination.write_bytes(b'preserve existing')
        trace, errors, sent = [], [], None
        with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
            listener.bind(('127.0.0.1',0)); listener.listen(1); listener.settimeout(3)
            def receive():
                connected, _ = listener.accept()
                with connected:
                    return network.receive_connected(connected, destination, server or self.server,
                        context=self.context if receive_context is None else receive_context,
                        timeout_seconds=timeout)
            future = pool.submit(receive)
            try:
                with socket.create_connection(listener.getsockname(), timeout=2) as connected:
                    if custom_sender:
                        custom_sender(connected, client or self.client)
                    else:
                        sent = network.send_connected(connected, source, client or self.client,
                            context=self.context, interval_seconds=0, timeout_seconds=timeout, trace=trace)
            except (PrivacyError, OSError, ValueError) as error:
                errors.append(type(error).__name__)
            try:
                received = future.result(timeout=4)
            except (PrivacyError, OSError, ValueError) as error:
                errors.append(type(error).__name__)
                received = None
        return source, destination, sent, received, trace, errors

    def assert_rejected(self, result, existing=False):
        _, destination, _, received, _, errors = result
        self.assertTrue(errors)
        self.assertIsNone(received)
        if existing:
            self.assertEqual(destination.read_bytes(), b'preserve existing')
        else:
            self.assertFalse(destination.exists())
        self.assertEqual(list(self.folder.glob('.privacy-*.tmp')), [])

    def test_real_tls_transfer_and_required_policy(self):
        source, destination, sent, received, trace, errors = self.attempt()
        self.assertFalse(errors)
        self.assertEqual(source.read_bytes(), destination.read_bytes())
        self.assertEqual(sent['group'], 'X25519MLKEM768')
        self.assertEqual(sent['cipher'], 'TLS_CHACHA20_POLY1305_SHA256')
        self.assertIsNone(sent['alpn'])
        self.assertEqual({event['bytes'] for event in trace}, {4096})

    def test_empty_transfer(self):
        source, destination, _, _, trace, errors = self.attempt(content=b'')
        self.assertFalse(errors)
        self.assertEqual(destination.read_bytes(), b'')
        self.assertEqual(len(trace), 2)

    def test_wrong_server_pin(self):
        bad = replace(self.client, peer_certificate=self.other_client.peer_certificate)
        self.assert_rejected(self.attempt(client=bad))

    def test_wrong_client_pin(self):
        self.assert_rejected(self.attempt(client=self.other_client))

    def test_wrong_context(self):
        self.assert_rejected(self.attempt(receive_context=b'other-object'))

    def test_required_group_policy_fails_closed(self):
        with patch.object(network, 'GROUP', 'not-an-accepted-group'):
            self.assert_rejected(self.attempt())

    def test_local_and_peer_identity_cannot_share_a_key(self):
        duplicate = replace(self.client, peer_certificate=self.client.certificate)
        first, second = socket.socketpair()
        with first, second:
            with self.assertRaisesRegex(ValueError, 'distinct public keys'):
                network.TLSStream(first, duplicate, False, 1)

    def test_authenticated_invalid_manifest(self):
        def sender(connected, credentials):
            stream = network.TLSStream(connected, credentials, False, 2)
            stream.sendall(pad_cell(network.MANIFEST.pack(network.MAGIC, MAX_BYTES+1, 1, context_hash(self.context))))
            stream.shutdown()
        self.assert_rejected(self.attempt(custom_sender=sender))

    def test_truncated_data_and_missing_close_notify(self):
        for complete in (False, True):
            with self.subTest(complete=complete):
                def sender(connected, credentials):
                    stream = network.TLSStream(connected, credentials, False, 2)
                    stream.sendall(pad_cell(network.MANIFEST.pack(network.MAGIC, 5000, 2, context_hash(self.context))))
                    stream.sendall(pad_cell(b'x'*4096))
                    if complete: stream.sendall(pad_cell(b'x'*904))
                    # Deliberately close TCP without TLS close_notify.
                self.assert_rejected(self.attempt(custom_sender=sender))

    def test_trailing_application_data(self):
        def sender(connected, credentials):
            stream = network.TLSStream(connected, credentials, False, 2)
            stream.sendall(pad_cell(network.MANIFEST.pack(network.MAGIC, 0, 1, context_hash(self.context))))
            stream.sendall(pad_cell(b'')); stream.sendall(b'extra')
            stream.shutdown()
        self.assert_rejected(self.attempt(custom_sender=sender))

    def test_network_output_no_overwrite(self):
        self.assert_rejected(self.attempt(existing=True), existing=True)

    def test_handshake_deadline_without_credentials_from_client(self):
        def sender(connected, credentials): time.sleep(0.2)
        self.assert_rejected(self.attempt(custom_sender=sender, timeout=0.1))

    def test_encrypted_identity_key(self):
        from cryptography.hazmat.primitives import serialization
        password = os.urandom(32)
        key = serialization.load_pem_private_key(Path(self.client.private_key).read_bytes(), None)
        path = self.write('encrypted-identity.key', key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password)))
        source, destination, _, _, _, errors = self.attempt(
            client=replace(self.client, private_key=path, password=password))
        self.assertFalse(errors)
        self.assertEqual(source.read_bytes(), destination.read_bytes())

    def test_real_send_and_receive_cli_processes(self):
        cli = HERE/'run.py'
        source = self.write('cli-network-source.bin', b'controlled CLI transfer'*200)
        destination = self.folder/'cli-network-received.bin'
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1',0))
            port = reservation.getsockname()[1]
        receiver_args = [sys.executable,'-B',str(cli),'receive','--bind','127.0.0.1','--port',str(port),
            '--cert',str(self.server.certificate),'--identity-key',str(self.server.private_key),
            '--peer-cert',str(self.server.peer_certificate),'--timeout','3',str(destination)]
        sender_args = [sys.executable,'-B',str(cli),'send','--host','127.0.0.1','--port',str(port),
            '--cert',str(self.client.certificate),'--identity-key',str(self.client.private_key),
            '--peer-cert',str(self.client.peer_certificate),'--timeout','3','--interval','0',str(source)]
        flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
        receiver = subprocess.Popen(receiver_args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                    text=True,creationflags=flags)
        try:
            deadline = time.monotonic()+4
            while True:
                sent = subprocess.run(sender_args,capture_output=True,text=True,timeout=4,
                                      creationflags=flags)
                if sent.returncode == 0 or receiver.poll() is not None or time.monotonic() >= deadline:
                    break
                time.sleep(0.05)
            stdout, stderr = receiver.communicate(timeout=4)
            self.assertEqual(sent.returncode,0,sent.stderr)
            self.assertEqual(receiver.returncode,0,stderr)
            self.assertEqual(destination.read_bytes(),source.read_bytes())
            self.assertEqual(json.loads(stdout)['profile'],network.PROFILE)
        finally:
            if receiver.poll() is None:
                receiver.terminate(); receiver.wait(timeout=2)


class IntegrationTests(Cases):
    def test_real_coldsteel_file_inside_opaque_wrapper(self):
        reference = HERE.parents[1]/'reference/ufn-python'
        sys.path.insert(0, str(reference))
        from coldsteel_ufn.storage import encrypt_file, decrypt_file
        source = self.write('source.txt', b'Actual COLDSTEEL authenticated-file integration\x00')
        inner, outer, unwrapped, restored = [self.folder/name for name in ('inner.csufn','opaque.bin','unwrapped.csufn','restored.txt')]
        inner_key = os.urandom(32)
        encrypt_file(source, inner, inner_key)
        files.seal_file(inner, outer, self.key, self.context)
        files.open_file(outer, unwrapped, self.key, self.context)
        decrypt_file(unwrapped, restored, inner_key)
        self.assertEqual(source.read_bytes(), restored.read_bytes())

    def test_controlled_metadata_size_and_timing_observations(self):
        global EXPOSURES
        EXPOSURES = run_measurements(BASE/'exposure')
        for item in EXPOSURES['files']:
            self.assertFalse(item['canary_found_in_ciphertext'])
            self.assertFalse(item['filename_serialized'])
            self.assertTrue(item['same_plaintext_rewrap_uses_fresh_header'])
        for item in EXPOSURES['network']:
            self.assertFalse(item['inner_canary_found_in_wire'])
            self.assertFalse(item['coldsteel_alpn_label_found_in_wire'])
            self.assertFalse(item['client_hello']['alpn_extension_present'])
            self.assertFalse(item['client_hello']['sni_extension_present'])
            interval = item['requested_minimum_application_gap_seconds']
            if interval:
                self.assertGreaterEqual(item['observed_application_gap_min_seconds'], interval-0.0002)
        def observed(size, mode):
            return next(x for x in EXPOSURES['network'] if x['input_bytes']==size and x['mode']==mode
                        and x['requested_minimum_application_gap_seconds'] in (None,0))
        self.assertEqual(observed(1000,'padded')['directions']['client_to_server']['wire_bytes'],
                         observed(3000,'padded')['directions']['client_to_server']['wire_bytes'])
        self.assertNotEqual(observed(1000,'unshaped-TLS-control')['directions']['client_to_server']['wire_bytes'],
                            observed(3000,'unshaped-TLS-control')['directions']['client_to_server']['wire_bytes'])


def main():
    global BASE
    parser = argparse.ArgumentParser()
    parser.add_argument('--work-dir', required=True)
    parser.add_argument('--report', required=True)
    parser.add_argument('--exposure-report', required=True)
    args = parser.parse_args()
    BASE = external_work_directory(args.work_dir)
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(cls)
        for cls in (FileTests, PacingTests, NetworkTests, IntegrationTests))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sources = {p.relative_to(HERE).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
               for p in sorted(HERE.rglob('*.py'))}
    import nacl
    from OpenSSL import SSL
    report = {'recorded_at_utc':datetime.now(timezone.utc).isoformat(),
        'passed':result.wasSuccessful(), 'tests_run':result.testsRun,
        'failures':[test.id() for test,_ in result.failures],
        'errors':[test.id() for test,_ in result.errors], 'source_sha256':sources,
        'pynacl_version':nacl.__version__, 'native_tls_openssl':SSL.SSLeay_version(SSL.SSLEAY_VERSION).decode(),
        'fixture_scope':'Generated, ephemeral credentials and synthetic files on local loopback only.',
        'limitations':'Functional/profile checks and controlled exposure observations only; no cryptanalytic or detector-resistance certification.'}
    for destination, value in ((args.report,report),(args.exposure_report,EXPOSURES)):
        path=Path(destination); path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8')
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    raise SystemExit(main())
