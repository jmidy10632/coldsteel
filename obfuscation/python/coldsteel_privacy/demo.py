"""Synthetic loopback fixtures. Generated test credentials stay outside the repo."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import socket
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .common import private_output
from .files import open_file, seal_file
from .network import TLSCredentials, receive_connected, send_file


def fixture_credentials(directory):
    """Generate ephemeral one-hour ML-DSA identities for controlled tests only."""
    from .common import io_path
    directory = io_path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    paths = {}
    for role in ('client', 'server'):
        key = mldsa.MLDSA65PrivateKey.generate()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'privacy-test-' + role)])
        now = datetime.now(timezone.utc)
        usage = ExtendedKeyUsageOID.CLIENT_AUTH if role == 'client' else ExtendedKeyUsageOID.SERVER_AUTH
        certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
            .add_extension(x509.ExtendedKeyUsage([usage]), False)
            .sign(key, None))
        cert_path, key_path = directory/(role + '.pem'), directory/(role + '.key')
        with private_output(cert_path) as writer:
            writer.write(certificate.public_bytes(serialization.Encoding.PEM))
        with private_output(key_path) as writer:
            writer.write(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        paths[role] = cert_path, key_path
    client = TLSCredentials(*paths['client'], paths['server'][0])
    server = TLSCredentials(*paths['server'], paths['client'][0])
    return client, server


def exchange(source, destination, client, server, context=b'', interval_seconds=0.002):
    """One real TCP/TLS loopback transfer, with bounded waits and no daemon."""
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as executor:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(10)
        address = listener.getsockname()
        def receive():
            connected, _ = listener.accept()
            with connected:
                return receive_connected(connected, destination, server, context=context, timeout_seconds=10)
        future = executor.submit(receive)
        trace = []
        sent = send_file(*address, source, client, context=context,
                         interval_seconds=interval_seconds, timeout_seconds=10, trace=trace)
        received = future.result(timeout=12)
    return {'sent': sent, 'received': received, 'application_write_trace': trace}


def external_work_directory(directory):
    path = Path(directory).resolve()
    repository = Path(__file__).resolve().parents[3]
    if path.is_relative_to(repository):
        raise ValueError('Demo credentials and captures must stay outside the repository')
    path.mkdir(parents=True, exist_ok=True)
    return path


def run_demo(work_dir):
    base = external_work_directory(work_dir)
    with tempfile.TemporaryDirectory(prefix='privacy-demo-', dir=base) as temporary:
        folder = Path(temporary).resolve()
        assert folder.is_relative_to(base) and folder != base
        client, server = fixture_credentials(folder/'credentials')
        inner = b'COLDSTEEL synthetic authenticated-object placeholder\x00' + os.urandom(12000)
        source, wrapped, received, restored = [folder/name for name in ('inner.bin', 'opaque.bin', 'received.bin', 'restored.bin')]
        source.write_bytes(inner)
        key, context = os.urandom(32), b'controlled-demo/object-v1'
        wrapped_info = seal_file(source, wrapped, key, context)
        transfer = exchange(wrapped, received, client, server, context)
        open_file(received, restored, key, context)
        assert restored.read_bytes() == inner
        return {'round_trip_passed': True, 'input_bytes': len(inner),
                'inner_sha256': hashlib.sha256(inner).hexdigest(), 'opaque_file': wrapped_info,
                'network': transfer, 'credentials': 'Ephemeral test fixtures removed with the private work directory',
                'limits': 'Loopback function and exposure observations only; TLS and connection metadata remain visible.'}
