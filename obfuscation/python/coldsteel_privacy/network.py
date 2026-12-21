"""Pinned native TLS 1.3 delivery with fixed application cells and pacing.

TLS stays recognizable. This is an ordinary TLS delivery profile, not obfs4 or
HTTP mimicry. Native OpenSSL implements the complete handshake and record layer.
"""
from dataclasses import dataclass, field
import hashlib
import hmac
from pathlib import Path
import select
import socket
import struct
import time

from OpenSSL import SSL, crypto
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from .common import (CELL_BYTES, MAX_BYTES, Pacer, PrivacyError, assert_snapshot,
                     bucket_cells, context_hash, finite_number, pad_cell,
                     private_output, regular_snapshot, size_guard, io_path)

PROFILE = 'COLDSTEEL-PADDED-PQTLS13-4096-v1'
GROUP = 'X25519MLKEM768'
CIPHER = 'TLS_CHACHA20_POLY1305_SHA256'
MANIFEST = struct.Struct('>8sQQ32s')
MAGIC = b'CSNET001'  # Application content encrypted by TLS, never a clear banner.


@dataclass(frozen=True)
class TLSCredentials:
    certificate: Path
    private_key: Path
    peer_certificate: Path
    password: bytes | None = field(default=None, repr=False)


class TLSStream:
    """Deadline-bounded TLS I/O over an already connected socket."""
    def __init__(self, connected_socket, credentials, server, timeout_seconds=30):
        timeout = finite_number(timeout_seconds, 'timeout_seconds', 0.1, 3600)
        if not isinstance(credentials, TLSCredentials):
            raise TypeError('TLSCredentials are required')
        self.socket = connected_socket
        self.deadline = time.monotonic() + timeout
        self.socket.setblocking(False)
        certificate = x509.load_pem_x509_certificate(io_path(credentials.certificate).read_bytes())
        peer_bytes = io_path(credentials.peer_certificate).read_bytes()
        if peer_bytes.count(b'-----BEGIN CERTIFICATE-----') != 1:
            raise ValueError('Exactly one out-of-band peer certificate is required')
        peer = x509.load_pem_x509_certificate(peer_bytes)
        for item in (certificate, peer):
            if not isinstance(item.public_key(), mldsa.MLDSA65PublicKey):
                raise ValueError('This profile requires ML-DSA-65 identity certificates')
            if item.subject != item.issuer:
                raise ValueError('This profile requires directly pinned self-signed certificates')
        self.peer_pin = hashlib.sha256(peer.public_bytes(serialization.Encoding.DER)).digest()
        local_public = certificate.public_key().public_bytes(serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        peer_public = peer.public_key().public_bytes(serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        if hmac.compare_digest(local_public, peer_public):
            raise ValueError('Local and peer identities must use distinct public keys')
        ctx = SSL.Context(SSL.TLS_SERVER_METHOD if server else SSL.TLS_CLIENT_METHOD)
        ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
        ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
        ctx.set_tls13_ciphersuites(CIPHER.encode('ascii'))
        ctx.set_options(SSL.OP_NO_TICKET | SSL.OP_NO_RENEGOTIATION)
        ctx.set_session_cache_mode(SSL.SESS_CACHE_OFF)
        ctx.use_certificate(certificate)
        private_bytes = io_path(credentials.private_key).read_bytes()
        if b'ENCRYPTED' in private_bytes and credentials.password is None:
            raise ValueError('Encrypted identity keys require an explicit password')
        private_key = crypto.load_privatekey(crypto.FILETYPE_PEM, private_bytes,
                                            passphrase=credentials.password)
        ctx.use_privatekey(private_key)
        ctx.check_privatekey()
        ctx.get_cert_store().add_cert(crypto.X509.from_cryptography(peer))
        ctx.get_cert_store().set_flags(crypto.X509StoreFlags.CHECK_SS_SIGNATURE)
        ctx.set_verify_depth(0)
        ctx.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT)
        # No ALPN, SNI, exporter, or custom application identifier is sent.
        # In particular, this does not advertise HTTP without implementing it.
        self.connection = SSL.Connection(ctx, connected_socket)
        if server:
            self.connection.set_accept_state()
        else:
            self.connection.set_connect_state()
        try:
            self._call(self.connection.do_handshake)
            actual = self.connection.get_peer_certificate(as_cryptography=True)
            if actual is None or not hmac.compare_digest(
                    hashlib.sha256(actual.public_bytes(serialization.Encoding.DER)).digest(), self.peer_pin):
                raise PrivacyError('TLS peer authentication failed')
            if (self.connection.get_protocol_version() != SSL.TLS1_3_VERSION
                    or self.connection.get_cipher_name() != CIPHER
                    or self.connection.get_group_name() != GROUP
                    or self.connection.get_alpn_proto_negotiated()):
                raise PrivacyError('Required TLS profile was not negotiated')
        except (SSL.Error, OSError) as error:
            raise PrivacyError('TLS authentication or transport failed') from error

    def _remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise PrivacyError('Transport deadline exceeded')
        return remaining

    def _wait(self, writing=False):
        readable, writable, _ = select.select(
            [] if writing else [self.socket], [self.socket] if writing else [], [], self._remaining())
        if not readable and not writable:
            raise PrivacyError('Transport deadline exceeded')

    def _call(self, operation, *args):
        while True:
            self._remaining()
            try:
                return operation(*args)
            except SSL.WantReadError:
                self._wait()
            except SSL.WantWriteError:
                self._wait(True)

    def sendall(self, data):
        position = 0
        try:
            while position < len(data):
                sent = self._call(self.connection.send, data[position:])
                if sent <= 0:
                    raise PrivacyError('Incomplete TLS write')
                position += sent
        except (SSL.Error, OSError) as error:
            raise PrivacyError('TLS transport failed') from error

    def read(self, length):
        try:
            return self._call(self.connection.recv, length)
        except SSL.ZeroReturnError:
            return b''  # Authenticated TLS close_notify only.
        except (SSL.Error, OSError) as error:
            raise PrivacyError('Incomplete TLS stream') from error

    def read_exact(self, length):
        data = bytearray()
        while len(data) < length:
            chunk = self.read(length - len(data))
            if not chunk:
                raise PrivacyError('Incomplete transfer')
            data.extend(chunk)
        return bytes(data)

    def shutdown(self):
        try:
            while not self._call(self.connection.shutdown):
                self._wait()
        except (SSL.Error, OSError) as error:
            raise PrivacyError('Incomplete TLS shutdown') from error

    @property
    def public_info(self):
        return {'profile': PROFILE, 'tls_version': 'TLSv1.3', 'group': GROUP,
                'cipher': CIPHER, 'alpn': None, 'server_name_indication': None}


def send_connected(connected_socket, source, credentials, context=b'', interval_seconds=0.01,
                   timeout_seconds=30, trace=None):
    binding = context_hash(context)
    pacer = Pacer(interval_seconds)
    timeout = finite_number(timeout_seconds, 'timeout_seconds', 0.1, 3600)
    with io_path(source).open('rb') as reader:
        snapshot = regular_snapshot(reader)
        size = snapshot[0]
        cells = bucket_cells(size)
        if cells * pacer.interval >= timeout:
            raise ValueError('Pacing requires a larger explicit transport deadline')
        stream = TLSStream(connected_socket, credentials, False, timeout)
        manifest = pad_cell(MANIFEST.pack(MAGIC, size, cells, binding))
        def write_cell(data):
            stream._remaining()
            event = pacer.send(stream.sendall, data)
            if trace is not None:
                trace.append(event)
        write_cell(manifest)
        remaining = size
        for index in range(cells):
            length = min(remaining, CELL_BYTES)
            data = reader.read(length)
            if len(data) != length:
                raise PrivacyError('Input changed during processing')
            remaining -= length
            write_cell(pad_cell(data))
        if remaining or reader.read(1):
            raise PrivacyError('Input changed during processing')
        assert_snapshot(reader, snapshot)
        stream.shutdown()
        return stream.public_info | {'input_bytes': size, 'data_cells': cells,
                                     'application_bytes': (cells + 1) * CELL_BYTES}


def receive_connected(connected_socket, destination, credentials, context=b'', timeout_seconds=30, journal=None):
    binding = context_hash(context)
    stream = TLSStream(connected_socket, credentials, True, timeout_seconds)
    manifest = stream.read_exact(CELL_BYTES)
    magic, size, cells, actual_binding = MANIFEST.unpack_from(manifest)
    size_guard(size)
    if magic != MAGIC or cells != bucket_cells(size) or actual_binding != binding:
        raise PrivacyError('Invalid transfer metadata')
    with (private_output(destination) if journal is None else private_output(destination,journal=journal)) as writer:
        remaining = size
        for index in range(cells):
            data = stream.read_exact(CELL_BYTES)
            length = min(remaining, CELL_BYTES)
            writer.write(data[:length])
            remaining -= length
        if remaining or stream.read(1):
            raise PrivacyError('Unexpected transfer data')
        stream.shutdown()
    return stream.public_info | {'output_bytes': size, 'data_cells': cells,
                                 'application_bytes': (cells + 1) * CELL_BYTES}


def send_file(host, port, source, credentials, **options):
    timeout = finite_number(options.get('timeout_seconds', 30), 'timeout_seconds', 0.1, 3600)
    with socket.create_connection((host, port), timeout=timeout) as connected:
        return send_connected(connected, source, credentials, **options)


def receive_one(host, port, destination, credentials, **options):
    timeout = finite_number(options.get('timeout_seconds', 30), 'timeout_seconds', 0.1, 3600)
    with socket.socket() as listener:
        listener.bind((host, port))
        listener.listen(1)
        listener.settimeout(timeout)
        connected, address = listener.accept()
        with connected:
            return receive_connected(connected, destination, credentials, **options)
