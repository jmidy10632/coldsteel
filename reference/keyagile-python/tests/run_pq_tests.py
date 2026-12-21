"""Functional native-TLS authentication and interoperability regressions."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.metadata
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT.parent/'ufn-python')]

from OpenSSL import SSL, crypto
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from coldsteel_keyagile.pqtls import (Identity, PinnedPeer, PQTlsEndpoint, EstablishmentError,
    demo_identity, establish_pair, establish_socket, load_identity, load_peer_pin,
    PROFILE, ALPN, CIPHER, GROUP, MAX_INPUT_FRAGMENT)

WORK = Path.cwd()/'work/coldsteel-pq-tests'


def reissue(identity, before, after, key=None):
    key = key or identity.private_key
    old = identity.certificate
    builder = (x509.CertificateBuilder().subject_name(old.subject).issuer_name(old.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(before).not_valid_after(after))
    for extension in old.extensions:
        builder = builder.add_extension(extension.value, extension.critical)
    return builder.sign(key, None)


def raw_peer(identity, trusted, alpn=ALPN, present_certificate=True):
    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_tls13_ciphersuites(CIPHER.encode())
    ctx.set_alpn_protos([alpn])
    ctx.get_cert_store().add_cert(crypto.X509.from_cryptography(trusted.certificate))
    ctx.set_verify(SSL.VERIFY_PEER)
    if present_certificate:
        ctx.use_certificate(identity.certificate)
        pem = identity.private_key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        ctx.use_privatekey(crypto.load_privatekey(crypto.FILETYPE_PEM, pem))
    conn = SSL.Connection(ctx, None)
    conn.set_connect_state()
    return conn


def pump_raw(client, server):
    client_done = False
    for step in range(128):
        if not client_done:
            try:
                client.do_handshake()
                client_done = True
            except (SSL.WantReadError, SSL.WantWriteError):
                pass
        server.advance()
        while True:
            try:
                fragment = client.bio_read(65536)
            except SSL.WantReadError:
                break
            server.receive_ciphertext(fragment)
        while True:
            fragment = server.drain_ciphertext()
            if not fragment:
                break
            client.bio_write(fragment)
        if client_done and server.complete:
            return
    raise AssertionError('Raw-peer test exceeded handshake work limit')


class PQTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = demo_identity(b'urn:coldsteel:peer:alice', 'initiator')
        cls.bob = demo_identity(b'urn:coldsteel:peer:bob', 'responder')
        cls.charlie = demo_identity(b'urn:coldsteel:peer:charlie', 'initiator')

    def setUp(self):
        self.resources = []

    def tearDown(self):
        for item in reversed(self.resources):
            item.close()

    def endpoints(self, client=None, server_pin=None):
        first = PQTlsEndpoint(client or self.alice, self.bob.pin())
        second = PQTlsEndpoint(self.bob, server_pin or self.alice.pin())
        self.resources.extend((first, second))
        return first, second

    def test_01_mutual_pq_handshake_and_key_agile_interoperability(self):
        first, second = self.endpoints()
        a, b = establish_pair(first, second)
        self.resources.extend((a.session, b.session))
        self.assertEqual(a.binding, b.binding)
        self.assertEqual(a.public_info['group'], GROUP)
        self.assertEqual(a.public_info['protocol'], 'TLSv1.3')
        self.assertEqual(a.public_info['certificate_key_and_signature'], 'ML-DSA-65')
        outgoing = a.session.create_handle('records', 'send', b'pq-test')
        incoming = b.session.create_handle('records', 'receive', b'pq-test')
        encoded = a.session.seal_record(outgoing, b'exporter-established payload')
        self.assertEqual(b.session.open_record(incoming, encoded), b'exporter-established payload')

    def test_02_export_before_handshake_and_duplicate_export_refused(self):
        first, second = self.endpoints()
        with self.assertRaises(EstablishmentError): first.export_session()
        a, b = establish_pair(first, second)
        self.resources.extend((a.session, b.session))
        with self.assertRaises(EstablishmentError): first.export_session()

    def test_03_untrusted_client_certificate_rejected(self):
        first, second = self.endpoints(server_pin=self.charlie.pin())
        with self.assertRaises(EstablishmentError): establish_pair(first, second)
        with self.assertRaises(EstablishmentError): second.export_session()

    def test_04_alpn_mismatch_rejected(self):
        first, second = self.endpoints()
        first._connection.set_alpn_protos([b'unrelated-protocol'])
        with self.assertRaises(EstablishmentError): establish_pair(first, second)

    def test_05_expired_identity_rejected_by_native_verification(self):
        now = datetime.now(timezone.utc)
        cert = reissue(self.alice, now-timedelta(days=2), now-timedelta(days=1))
        expired = Identity(self.alice.identity_id, self.alice.role, cert, self.alice.private_key)
        first, second = self.endpoints(client=expired, server_pin=expired.pin())
        with self.assertRaises(EstablishmentError): establish_pair(first, second)

    def test_06_missing_client_certificate_rejected(self):
        server = PQTlsEndpoint(self.bob, self.alice.pin())
        self.resources.append(server)
        client = raw_peer(self.alice, self.bob, present_certificate=False)
        with self.assertRaises(EstablishmentError): pump_raw(client, server)

    def test_07_independent_stdlib_peer_classical_group_refused(self):
        WORK.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(prefix='stdlib-peer-', dir=WORK)
        folder = Path(temporary.name).resolve()
        assert folder.is_relative_to(WORK.resolve()) and folder != WORK.resolve()
        try:
            cert, key = folder/'fixture-cert.pem', folder/'fixture-key.pem'
            cert.write_bytes(self.alice.certificate.public_bytes(serialization.Encoding.PEM))
            key.write_bytes(self.alice.private_key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False  # Identity is an explicitly pinned URI, not a DNS name.
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_verify_locations(cadata=self.bob.certificate.public_bytes(serialization.Encoding.PEM).decode())
            ctx.load_cert_chain(cert, key)
            ctx.set_ecdh_curve('X25519')
            ctx.set_alpn_protocols([ALPN.decode()])
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            client = ctx.wrap_bio(incoming, outgoing, server_side=False, server_hostname=None)
            server = PQTlsEndpoint(self.bob, self.alice.pin())
            self.resources.append(server)
            client_done = False
            with self.assertRaises(EstablishmentError):
                for step in range(128):
                    if not client_done:
                        try:
                            client.do_handshake()
                            client_done = True
                        except (ssl.SSLWantReadError, ssl.SSLWantWriteError): pass
                    server.advance()
                    fragment = outgoing.read()
                    if fragment: server.receive_ciphertext(fragment)
                    while True:
                        fragment = server.drain_ciphertext()
                        if not fragment: break
                        incoming.write(fragment)
            self.assertEqual(server._connection.get_group_name().upper(), 'X25519')
            with self.assertRaises(EstablishmentError): server.export_session()
        finally:
            temporary.cleanup()

    def test_08_classical_identity_and_wrong_roles_refused(self):
        now = datetime.now(timezone.utc)
        key = ed25519.Ed25519PrivateKey.generate()
        cert = reissue(self.alice, now-timedelta(minutes=1), now+timedelta(hours=1), key)
        with self.assertRaises(ValueError): PinnedPeer(self.alice.identity_id, 'initiator', cert)
        with self.assertRaises(ValueError): PQTlsEndpoint(self.alice, self.charlie.pin())
        with self.assertRaises(ValueError): PinnedPeer(b'urn:coldsteel:peer:other', 'initiator', self.alice.certificate)

    def test_09_fragment_and_closed_endpoint_limits(self):
        first, second = self.endpoints()
        with self.assertRaises(EstablishmentError): first.receive_ciphertext(bytes(MAX_INPUT_FRAGMENT+1))
        with self.assertRaises(EstablishmentError): first.export_session()
        second.close()
        with self.assertRaises(EstablishmentError): second.advance()
        local, stalled = socket.socketpair()
        try:
            with self.assertRaises(EstablishmentError):
                establish_socket(local, self.alice, self.bob.pin(), timeout_seconds=0.03)
            self.assertEqual(local.fileno(), -1)
        finally:
            local.close()
            stalled.close()

    def test_10_exact_pin_rejects_reissued_same_key_certificate(self):
        now = datetime.now(timezone.utc)
        cert = reissue(self.alice, now-timedelta(minutes=1), now+timedelta(hours=1))
        renewed = Identity(self.alice.identity_id, self.alice.role, cert, self.alice.private_key)
        first, second = self.endpoints(client=renewed)
        with self.assertRaises(EstablishmentError): establish_pair(first, second)

    def test_11_fresh_handshakes_have_distinct_bindings(self):
        first, second = self.endpoints()
        a, b = establish_pair(first, second)
        third, fourth = self.endpoints()
        c, d = establish_pair(third, fourth)
        self.resources.extend(item.session for item in (a, b, c, d))
        self.assertNotEqual(a.binding.session_id, c.binding.session_id)
        self.assertNotEqual(a.binding.transcript_sha384, c.binding.transcript_sha384)

    def test_12_dedicated_loopback_socket_exchange(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(5)
            address = listener.getsockname()
            def server():
                conn, remote = listener.accept()
                return establish_socket(conn, self.bob, self.alice.pin())
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(server)
                a = establish_socket(socket.create_connection(address, timeout=5), self.alice, self.bob.pin())
                self.resources.append(a.session)
                b = future.result(timeout=8)
                self.resources.append(b.session)
            self.assertEqual(a.binding, b.binding)
            outgoing = a.session.create_handle('records', 'send', b'tcp-test')
            incoming = b.session.create_handle('records', 'receive', b'tcp-test')
            record = a.session.seal_record(outgoing, b'loopback-established')
            self.assertEqual(b.session.open_record(incoming, record), b'loopback-established')

    def test_13_credential_loaders_and_encrypted_private_key(self):
        cert = self.alice.certificate.public_bytes(serialization.Encoding.PEM)
        private = self.alice.private_key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b'public-fixture-password'))
        loaded = load_identity(cert, private, self.alice.identity_id, 'initiator', b'public-fixture-password')
        self.assertEqual(loaded.pin().fingerprint, self.alice.pin().fingerprint)
        self.assertEqual(load_peer_pin(cert, self.alice.identity_id, 'initiator').fingerprint, loaded.pin().fingerprint)
        with self.assertRaises(ValueError): load_identity(cert, private, self.alice.identity_id, 'initiator', b'wrong')

    def test_14_cli_demo_and_bounded_work(self):
        done = subprocess.run([sys.executable, '-B', str(ROOT/'run.py'), 'pq-demo'], capture_output=True, text=True, check=True)
        report = json.loads(done.stdout)
        self.assertEqual(report['profile'], PROFILE)
        self.assertTrue(report['matching_bindings'] and report['key_agile_record_round_trip'])
        first, second = self.endpoints()
        with self.assertRaises(EstablishmentError): establish_pair(first, second, max_steps=1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--work-dir', type=Path)
    parser.add_argument('--report', type=Path, default=ROOT/'tests/pq-validation.json')
    args = parser.parse_args()
    global WORK
    if args.work_dir: WORK = args.work_dir.resolve()
    start = time.perf_counter()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(PQTests))
    report = {'profile': PROFILE, 'tests_run': result.testsRun, 'failures': len(result.failures),
        'errors': len(result.errors), 'passed': result.wasSuccessful(),
        'elapsed_seconds': round(time.perf_counter()-start, 3),
        'libraries': {name: importlib.metadata.version(name) for name in ('cryptography','pyOpenSSL','pycryptodome','cffi','pycparser')},
        'tls_openssl': SSL.SSLeay_version(SSL.SSLEAY_VERSION).decode(),
        'stdlib_openssl_control': ssl.OPENSSL_VERSION,
        'checks': [name for name in dir(PQTests) if name.startswith('test_')],
        'source_sha256': {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(ROOT.rglob('*.py')) if '__pycache__' not in p.parts},
        'limitations': 'Functional authentication/interoperability validation only. No independent protocol audit, FIPS validation, physical/side-channel evaluation or cryptanalytic security-margin claim. Pins require authentic out-of-band provisioning; demo identities are ephemeral.'}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    raise SystemExit(main())
