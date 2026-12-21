"""Authenticated PQ establishment using the native OpenSSL TLS 1.3 engine.

Policy: exact pinned self-signed ML-DSA-65 identity certificates, mutual TLS,
X25519MLKEM768, ChaCha20-Poly1305, fixed ALPN and a context-bound TLS exporter.
The memory-BIO interface carries real TLS records through a caller's transport.
No KEM, signature, TLS handshake or TLS key schedule is reimplemented here.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import math
import socket
import time

from OpenSSL import SSL, crypto
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

from coldsteel_ufn.core import require_bytes
from .core import Binding, KeyAgileSession, _fields

PROFILE = 'COLDSTEEL-PQTLS13-X25519MLKEM768-MLDSA65-v1'
ALPN = b'coldsteel-keyagile-pq/1'
GROUP = 'X25519MLKEM768'
CIPHER = 'TLS_CHACHA20_POLY1305_SHA256'
MLDSA65_OID = '2.16.840.1.101.3.4.3.18'
EXPORTER_LABEL = b'EXPORTER-COLDSTEEL-KeyAgile-root-v1'
MAX_HANDSHAKE_BYTES = 1 << 20
MAX_INPUT_FRAGMENT = 65536


class EstablishmentError(ValueError):
    """TLS authentication, negotiated policy, transport or lifecycle failed."""


def _identity_id(value):
    value = require_bytes(value, 'identity_id')
    if not 1 <= len(value) <= 256:
        raise ValueError('Identity identifier must contain 1..256 bytes')
    try:
        text = value.decode('ascii')
    except UnicodeDecodeError as error:
        raise ValueError('Identity identifier must be an ASCII URI') from error
    if not text.startswith('urn:coldsteel:peer:') or any(ord(c) < 33 or ord(c) > 126 for c in text):
        raise ValueError('Identity must be a printable urn:coldsteel:peer: URI')
    return value


def _validate_certificate(certificate, identity_id, role):
    if not isinstance(certificate, x509.Certificate):
        raise TypeError('certificate must be an X.509 Certificate')
    if role not in ('initiator', 'responder'):
        raise ValueError('Invalid endpoint role')
    if not isinstance(certificate.public_key(), mldsa.MLDSA65PublicKey):
        raise ValueError('The identity key must be ML-DSA-65')
    if certificate.signature_algorithm_oid.dotted_string != MLDSA65_OID:
        raise ValueError('The certificate signature must be ML-DSA-65')
    if certificate.issuer != certificate.subject:
        raise ValueError('This profile requires an exactly pinned self-signed identity certificate')
    try:
        certificate.public_key().verify(certificate.signature, certificate.tbs_certificate_bytes)
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        basic = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except Exception as error:
        raise ValueError('Invalid identity certificate') from error
    wanted = ExtendedKeyUsageOID.CLIENT_AUTH if role == 'initiator' else ExtendedKeyUsageOID.SERVER_AUTH
    if (identity_id.decode('ascii') not in names.get_values_for_type(x509.UniformResourceIdentifier)
            or not usage.digital_signature or basic.ca or wanted not in eku):
        raise ValueError('Certificate identity, purpose or constraints do not match policy')


@dataclass(frozen=True)
class PinnedPeer:
    """An out-of-band provisioned exact certificate pin and its authorized role."""
    identity_id: bytes
    role: str
    certificate: x509.Certificate = field(repr=False)

    def __post_init__(self):
        object.__setattr__(self, 'identity_id', _identity_id(self.identity_id))
        _validate_certificate(self.certificate, self.identity_id, self.role)

    @property
    def fingerprint(self):
        return hashlib.sha256(self.certificate.public_bytes(serialization.Encoding.DER)).digest()


@dataclass(frozen=True)
class Identity:
    identity_id: bytes
    role: str
    certificate: x509.Certificate = field(repr=False)
    private_key: mldsa.MLDSA65PrivateKey = field(repr=False)

    def __post_init__(self):
        object.__setattr__(self, 'identity_id', _identity_id(self.identity_id))
        _validate_certificate(self.certificate, self.identity_id, self.role)
        if not isinstance(self.private_key, mldsa.MLDSA65PrivateKey):
            raise TypeError('private_key must be an ML-DSA-65 private key')
        encoding, form = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        if self.private_key.public_key().public_bytes(encoding, form) != self.certificate.public_key().public_bytes(encoding, form):
            raise ValueError('Identity private key does not match its certificate')

    def pin(self):
        return PinnedPeer(self.identity_id, self.role, self.certificate)


def load_identity(certificate_pem, private_key_pem, identity_id, role, password=None):
    """Load caller-provisioned material; passwords and keys are never logged."""
    certificate = x509.load_pem_x509_certificate(require_bytes(certificate_pem, 'certificate_pem'))
    private_key = serialization.load_pem_private_key(require_bytes(private_key_pem, 'private_key_pem'), password)
    return Identity(identity_id, role, certificate, private_key)


def load_peer_pin(certificate_pem, identity_id, role):
    certificate = x509.load_pem_x509_certificate(require_bytes(certificate_pem, 'certificate_pem'))
    return PinnedPeer(identity_id, role, certificate)


def demo_identity(identity_id, role):
    """Generate an ephemeral one-hour demo credential in memory, not a CA."""
    identity_id = _identity_id(identity_id)
    if role not in ('initiator', 'responder'):
        raise ValueError('Invalid endpoint role')
    key = mldsa.MLDSA65PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identity_id.decode('ascii'))])
    now = datetime.now(timezone.utc)
    usage = ExtendedKeyUsageOID.CLIENT_AUTH if role == 'initiator' else ExtendedKeyUsageOID.SERVER_AUTH
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
        .add_extension(x509.ExtendedKeyUsage([usage]), False)
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(identity_id.decode('ascii'))]), False)
        .sign(key, None))
    return Identity(identity_id, role, certificate, key)


def _context(identity, peer):
    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD if identity.role == 'initiator' else SSL.TLS_SERVER_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_tls13_ciphersuites(CIPHER.encode('ascii'))
    ctx.set_options(SSL.OP_NO_TICKET | SSL.OP_NO_RENEGOTIATION)
    ctx.set_session_cache_mode(SSL.SESS_CACHE_OFF)
    ctx.use_certificate(identity.certificate)
    # pyOpenSSL's public cryptography-key conversion does not yet accept ML-DSA.
    # Its public PEM loader bridges to the same native EVP key without private
    # FFI access. The temporary PEM remains in Python memory; no erasure claim.
    pem = identity.private_key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    ctx.use_privatekey(crypto.load_privatekey(crypto.FILETYPE_PEM, pem))
    ctx.check_privatekey()
    store = ctx.get_cert_store()
    store.add_cert(crypto.X509.from_cryptography(peer.certificate))
    store.set_flags(crypto.X509StoreFlags.CHECK_SS_SIGNATURE)
    ctx.set_verify_depth(0)
    ctx.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT)
    if identity.role == 'initiator':
        ctx.set_alpn_protos([ALPN])
    else:
        def select_alpn(connection, offered):
            if ALPN not in offered:
                raise SSL.Error('Required COLDSTEEL ALPN was not offered')
            return ALPN
        ctx.set_alpn_select_callback(select_alpn)
    return ctx


@dataclass(repr=False)
class EstablishedSession:
    session: KeyAgileSession
    binding: Binding
    public_info: dict


class PQTlsEndpoint:
    """Bounded TLS handshake over memory BIOs; feed/drain using your transport.

    Export once after local handshake and policy checks. Fresh native TLS objects
    are created for every endpoint; tickets/resumption and early data are unused.
    This object supplies no socket server or application-record multiplexing.
    """
    def __init__(self, identity, peer, session_store=None, credential_lease=None):
        if not isinstance(identity, Identity) or not isinstance(peer, PinnedPeer):
            raise TypeError('An Identity and PinnedPeer are required')
        if identity.role == peer.role or identity.identity_id == peer.identity_id:
            raise ValueError('Endpoints must have opposite roles and distinct identities')
        self._identity, self._peer = identity, peer
        if session_store is not None:
            from .durable import Vault
            if not isinstance(session_store, Vault): raise TypeError('session_store must be a Vault')
        if (credential_lease is None) != (session_store is None):
            raise ValueError('Durable managed establishment requires both a vault and its credential lease')
        self._session_store, self._credential_lease = session_store, credential_lease
        self._connection = SSL.Connection(_context(identity, peer), None)
        if identity.role == 'initiator':
            self._connection.set_connect_state()
        else:
            self._connection.set_accept_state()
        self._received = 0
        self._complete = False
        self._failed = False
        self._exported = False

    @property
    def complete(self):
        return self._complete and not self._failed

    def _live(self):
        if self._failed:
            raise EstablishmentError('TLS endpoint has failed or been closed')

    def receive_ciphertext(self, data):
        self._live()
        value = require_bytes(data, 'TLS fragment')
        if not value or len(value) > MAX_INPUT_FRAGMENT:
            self._failed = True
            raise EstablishmentError('Invalid TLS fragment length')
        self._received += len(value)
        if self._received > MAX_HANDSHAKE_BYTES:
            self._failed = True
            raise EstablishmentError('TLS handshake input limit exceeded')
        try:
            if self._connection.bio_write(value) != len(value):
                raise EstablishmentError('Incomplete TLS input write')
        except (SSL.Error, EstablishmentError) as error:
            self._failed = True
            raise EstablishmentError('TLS input failed') from error

    def drain_ciphertext(self):
        self._live()
        try:
            return self._connection.bio_read(MAX_INPUT_FRAGMENT)
        except SSL.WantReadError:
            return b''

    def advance(self):
        self._live()
        if self._complete:
            return True
        try:
            self._connection.do_handshake()
            self._check_policy()
            self._complete = True
        except (SSL.WantReadError, SSL.WantWriteError):
            return False
        except (SSL.Error, EstablishmentError) as error:
            self._failed = True
            raise EstablishmentError('TLS authentication or required policy failed') from error
        return True

    def _check_policy(self):
        conn = self._connection
        if (conn.get_protocol_version() != SSL.TLS1_3_VERSION or conn.get_group_name() != GROUP
                or conn.get_cipher_name() != CIPHER or conn.get_alpn_proto_negotiated() != ALPN):
            raise EstablishmentError('Required TLS version, hybrid group, cipher or ALPN was not negotiated')
        certificate = conn.get_peer_certificate(as_cryptography=True)
        if certificate is None:
            raise EstablishmentError('Mutual certificate authentication is required')
        digest = hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).digest()
        if not hmac.compare_digest(digest, self._peer.fingerprint):
            raise EstablishmentError('Peer certificate does not match its provisioned pin')
        _validate_certificate(certificate, self._peer.identity_id, self._peer.role)
        if self._credential_lease is not None:
            try:
                self._credential_lease.validate(self._identity, self._peer)
            except ValueError as error:
                raise EstablishmentError('Managed credential authorization changed') from error

    def export_session(self):
        self._live()
        if not self._complete or self._exported:
            raise EstablishmentError('Export requires a completed handshake and is permitted once')
        # Recheck native negotiated state and pin immediately before exporting.
        self._check_policy()
        conn = self._connection
        local_pin = self._identity.pin()
        if self._identity.role == 'initiator':
            initiator, responder = local_pin, self._peer
            first_finished, second_finished = conn.get_finished(), conn.get_peer_finished()
        else:
            initiator, responder = self._peer, local_pin
            first_finished, second_finished = conn.get_peer_finished(), conn.get_finished()
        client_random, server_random = conn.client_random(), conn.server_random()
        if any(not isinstance(value, bytes) or len(value) != 32
               for value in (client_random, server_random, first_finished, second_finished)):
            self._failed = True
            raise EstablishmentError('TLS handshake binding material is unavailable')
        metadata = _fields(PROFILE.encode('ascii'), ALPN, b'TLSv1.3', GROUP.encode('ascii'),
            CIPHER.encode('ascii'), initiator.identity_id, responder.identity_id,
            initiator.fingerprint, responder.fingerprint, client_random, server_random,
            first_finished, second_finished)
        session_id = hashlib.sha256(_fields(b'COLDSTEEL-TLS-session-id-v1', metadata)).digest()
        binding = Binding(PROFILE.encode('ascii'), session_id, initiator.identity_id,
                          responder.identity_id, hashlib.sha384(metadata).digest())
        secret = conn.export_keying_material(EXPORTER_LABEL, 32, context=binding.encode())
        session = KeyAgileSession(secret, binding, self._identity.role)
        if self._session_store is not None:
            temporary = session
            try:
                session = self._session_store.persist_session(temporary, self._credential_lease)
            finally:
                temporary.close()
        self._exported = True
        info = {'protocol': 'TLSv1.3', 'group': GROUP, 'cipher': CIPHER,
                'certificate_key_and_signature': 'ML-DSA-65',
                'authentication': 'mutual TLS with out-of-band exact certificate pins',
                'alpn': ALPN.decode('ascii'), 'session_id': session_id.hex(),
                'openssl': SSL.SSLeay_version(SSL.SSLEAY_VERSION).decode()}
        info['durable_state'] = self._session_store is not None
        return EstablishedSession(session, binding, info)

    def close(self):
        self._failed = True
        self._complete = False
        self._connection.bio_shutdown()


def establish_pair(initiator, responder, max_steps=128):
    """In-process transport fixture for two real, distinct native TLS engines."""
    if (not isinstance(initiator, PQTlsEndpoint) or not isinstance(responder, PQTlsEndpoint)
            or initiator._identity.role != 'initiator' or responder._identity.role != 'responder'):
        raise ValueError('Ordered initiator/responder endpoints are required')
    if type(max_steps) is not int or not 1 <= max_steps <= 1024:
        raise ValueError('Invalid handshake work limit')
    try:
        for step in range(max_steps):
            initiator.advance()
            responder.advance()
            for source, target in ((initiator, responder), (responder, initiator)):
                while True:
                    fragment = source.drain_ciphertext()
                    if not fragment:
                        break
                    target.receive_ciphertext(fragment)
            if initiator.complete and responder.complete:
                return initiator.export_session(), responder.export_session()
        raise EstablishmentError('TLS handshake work limit exceeded')
    except Exception:
        initiator.close()
        responder.close()
        raise


def establish_socket(connected_socket, identity, peer, timeout_seconds=5.0):
    """Consume and close a dedicated connected TCP socket after establishment.

    No application data is sent on this connection. Use the returned key-agile
    session through the application's separately specified data transport.
    """
    if not isinstance(connected_socket, socket.socket):
        raise TypeError('A connected socket is required')
    if (type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds)
            or not 0 < timeout_seconds <= 30):
        raise ValueError('Timeout must be finite and in (0,30] seconds')
    endpoint = None
    deadline = time.monotonic() + timeout_seconds
    def apply_deadline():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise EstablishmentError('TLS establishment timed out')
        connected_socket.settimeout(remaining)
    try:
        connected_socket.getpeername()
        endpoint = PQTlsEndpoint(identity, peer)
        for step in range(128):
            apply_deadline()
            endpoint.advance()
            while True:
                fragment = endpoint.drain_ciphertext()
                if not fragment:
                    break
                apply_deadline()
                connected_socket.sendall(fragment)
            apply_deadline()
            if endpoint.complete:
                return endpoint.export_session()
            fragment = connected_socket.recv(MAX_INPUT_FRAGMENT)
            if not fragment:
                raise EstablishmentError('EOF before completed TLS establishment')
            endpoint.receive_ciphertext(fragment)
        raise EstablishmentError('TLS handshake work limit exceeded')
    except OSError as error:
        raise EstablishmentError('TLS transport failed or timed out') from error
    finally:
        if endpoint is not None:
            endpoint.close()
        connected_socket.close()


def demo():
    """A real PQ TLS handshake over in-process BIO transport; no listener."""
    alice = demo_identity(b'urn:coldsteel:peer:alice', 'initiator')
    bob = demo_identity(b'urn:coldsteel:peer:bob', 'responder')
    first, second = PQTlsEndpoint(alice, bob.pin()), PQTlsEndpoint(bob, alice.pin())
    established = []
    try:
        a, b = establish_pair(first, second)
        established = [a, b]
        outgoing = a.session.create_handle('records', 'send', b'pq-demo')
        incoming = b.session.create_handle('records', 'receive', b'pq-demo')
        record = a.session.seal_record(outgoing, b'Authenticated PQ establishment', (b'pq-demo',))
        recovered = b.session.open_record(incoming, record, (b'pq-demo',))
        return {'profile': PROFILE, **a.public_info,
                'matching_bindings': a.binding == b.binding,
                'key_agile_record_round_trip': recovered == b'Authenticated PQ establishment',
                'transport': 'in-process TLS memory BIOs; no network listener',
                'credentials': 'ephemeral demo identities pinned out of band in this fixture'}
    finally:
        for item in established:
            item.session.close()
        first.close()
        second.close()
