"""Explicit administrative provisioning and staged ML-DSA identity rotation.

An authorized local caller supplies the vault KEK and confirms fingerprints
obtained through an authentic external channel. This is not TOFU, an enrollment
web service, a CA, or a protocol for bootstrapping trust without an authority.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

from coldsteel_ufn.core import require_bytes
from .core import _uint64
from .durable import VaultError, CredentialChanged, PendingDeliveryError
from .pqtls import Identity, PinnedPeer, PQTlsEndpoint, _identity_id


def issue_identity(identity_id, role, valid_days=30):
    identity_id = _identity_id(identity_id)
    if role not in ('initiator', 'responder'): raise ValueError('Invalid identity role')
    if type(valid_days) is not int or not 1 <= valid_days <= 365:
        raise ValueError('valid_days must be an integer in 1..365')
    key = mldsa.MLDSA65PrivateKey.generate()
    # The full URI is in SAN; the common name respects its 64-character limit.
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hashlib.sha256(identity_id).hexdigest())])
    now = datetime.now(timezone.utc)
    eku = ExtendedKeyUsageOID.CLIENT_AUTH if role == 'initiator' else ExtendedKeyUsageOID.SERVER_AUTH
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
        .add_extension(x509.ExtendedKeyUsage([eku]), False)
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(identity_id.decode('ascii'))]), False)
        .sign(key, None))
    return Identity(identity_id, role, certificate, key)


def _name(kind, identity_id):
    return kind+'/'+hashlib.sha256(_identity_id(identity_id)).hexdigest()


def _encode(identity):
    pin = identity.pin() if isinstance(identity, Identity) else identity
    return {'identity_id': pin.identity_id.hex(), 'role': pin.role,
        'certificate': pin.certificate.public_bytes(serialization.Encoding.PEM).decode('ascii'),
        'fingerprint': pin.fingerprint.hex(),
        'private_key': identity.private_key.private_bytes(serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).hex() if isinstance(identity, Identity) else None}


def _decode(value, private=False):
    certificate = x509.load_pem_x509_certificate(value['certificate'].encode('ascii'))
    identity_id = bytes.fromhex(value['identity_id'])
    if private:
        key = serialization.load_der_private_key(bytes.fromhex(value['private_key']), None)
        return Identity(identity_id, value['role'], certificate, key)
    return PinnedPeer(identity_id, value['role'], certificate)


def _valid_time(value):
    certificate = x509.load_pem_x509_certificate(value['certificate'].encode('ascii'))
    now = datetime.now(timezone.utc)
    if not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc:
        raise CredentialChanged('Provisioned credential is not currently valid')


def validate_references(vault, conn, references):
    for reference in references:
        entry, revision = vault._get(conn, reference['entry'])
        if (entry['revoked'] or entry['generation'] != reference['generation']
                or entry['active']['fingerprint'] != reference['fingerprint']):
            raise CredentialChanged('Credential was rotated or revoked; establish a new managed session')
        _valid_time(entry['active'])


@dataclass(frozen=True)
class CredentialLease:
    vault: object
    references: list

    def validate(self, identity, peer):
        if (self.references[0]['fingerprint'] != identity.pin().fingerprint.hex()
                or self.references[1]['fingerprint'] != peer.fingerprint.hex()):
            raise CredentialChanged('Endpoint credentials do not match their authorization lease')
        with self.vault._transaction() as conn:
            validate_references(self.vault, conn, self.references)


class CredentialStore:
    def __init__(self, vault):
        self._vault = vault

    def enroll(self, identity_id, role, valid_days=30):
        identity = issue_identity(identity_id, role, valid_days)
        entry = {'generation': 1, 'active': _encode(identity), 'pending': None,
                 'retired_fingerprints': [], 'revoked': False}
        with self._vault._transaction() as conn:
            self._vault._put(conn, _name('identity', identity_id), entry)
        return identity.pin()

    def provision_peer(self, peer, confirmed_fingerprint):
        if not isinstance(peer, PinnedPeer): raise TypeError('PinnedPeer required')
        confirmed = require_bytes(confirmed_fingerprint, 'confirmed_fingerprint', 32)
        if not hmac.compare_digest(confirmed, peer.fingerprint):
            raise VaultError('Out-of-band fingerprint confirmation does not match')
        entry = {'generation': 1, 'active': _encode(peer), 'pending': None,
                 'retired_fingerprints': [], 'revoked': False}
        _valid_time(entry['active'])
        with self._vault._transaction() as conn:
            self._vault._put(conn, _name('peer', peer.identity_id), entry)

    def status(self, identity_id, kind='identity'):
        if kind not in ('identity', 'peer'): raise ValueError('Unknown credential kind')
        with self._vault._transaction() as conn:
            entry, revision = self._vault._get(conn, _name(kind, identity_id))
            return {'identity_id': bytes.fromhex(entry['active']['identity_id']).decode('ascii'),
                'role': entry['active']['role'], 'generation': entry['generation'],
                'fingerprint': entry['active']['fingerprint'], 'revoked': entry['revoked'],
                'pending_fingerprint': None if entry['pending'] is None else entry['pending']['fingerprint']}

    def export_pin(self, identity_id, kind='identity', pending=False):
        if kind not in ('identity', 'peer'): raise ValueError('Unknown credential kind')
        with self._vault._transaction() as conn:
            entry, revision = self._vault._get(conn, _name(kind, identity_id))
            if entry['revoked']: raise CredentialChanged('Credential is revoked')
            value = entry['pending'] if pending else entry['active']
            if value is None: raise VaultError('No staged credential')
            return _decode(value)

    def _current(self, conn, kind, identity_id, expected_generation):
        _uint64(expected_generation, 'expected_generation')
        entry, revision = self._vault._get(conn, _name(kind, identity_id))
        if entry['revoked'] or entry['generation'] != expected_generation:
            raise CredentialChanged('Credential generation changed or was revoked')
        return entry, revision

    def stage_identity_rotation(self, identity_id, expected_generation, valid_days=30):
        with self._vault._transaction() as conn:
            entry, revision = self._current(conn, 'identity', identity_id, expected_generation)
            if entry['pending'] is not None: raise VaultError('A rotation is already staged')
            _uint64(entry['generation']+1, 'next generation')
            identity = issue_identity(identity_id, entry['active']['role'], valid_days)
            entry['pending'] = _encode(identity)
            self._vault._put(conn, _name('identity', identity_id), entry, revision)
        return identity.pin()

    def stage_peer_rotation(self, peer, confirmed_fingerprint, expected_generation, expected_current_fingerprint):
        if not isinstance(peer, PinnedPeer): raise TypeError('PinnedPeer required')
        confirmation = require_bytes(confirmed_fingerprint, 'confirmed_fingerprint', 32)
        previous = require_bytes(expected_current_fingerprint, 'expected_current_fingerprint', 32)
        if not hmac.compare_digest(confirmation, peer.fingerprint):
            raise VaultError('New fingerprint confirmation does not match')
        with self._vault._transaction() as conn:
            entry, revision = self._current(conn, 'peer', peer.identity_id, expected_generation)
            if not hmac.compare_digest(previous.hex(), entry['active']['fingerprint']):
                raise CredentialChanged('Current peer fingerprint changed')
            if entry['pending'] is not None: raise VaultError('A rotation is already staged')
            if peer.role != entry['active']['role'] or peer.fingerprint.hex() == entry['active']['fingerprint']:
                raise VaultError('Rotation requires the same role and a new certificate')
            _uint64(entry['generation']+1, 'next generation')
            entry['pending'] = _encode(peer)
            _valid_time(entry['pending'])
            self._vault._put(conn, _name('peer', peer.identity_id), entry, revision)

    def activate_rotation(self, identity_id, expected_generation, kind='identity'):
        if kind not in ('identity', 'peer'): raise ValueError('Unknown credential kind')
        with self._vault._transaction() as conn:
            entry, revision = self._current(conn, kind, identity_id, expected_generation)
            if entry['pending'] is None: raise VaultError('No staged rotation')
            target = _name(kind, identity_id)
            for (name,) in conn.execute("SELECT name FROM entries WHERE name LIKE 'session/%'"):
                state, unused = self._vault._get(conn, name)
                if (not state['retired'] and any(ref['entry'] == target for ref in state['credential_refs'])
                        and any(slot['inbox'] is not None or slot['outbox'] is not None for slot in state['slots'].values())):
                    raise PendingDeliveryError('Drain managed session deliveries before planned credential rotation')
                if (not state['retired'] and any(ref['entry'] == target for ref in state['credential_refs'])
                        and any(not slot['revoked'] and slot['purpose'] in ('files', 'sectors') for slot in state['slots'].values())):
                    raise PendingDeliveryError('Migrate storage data and revoke its handles before credential rotation')
            _valid_time(entry['pending'])
            entry['retired_fingerprints'].append(entry['active']['fingerprint'])
            entry['active'], entry['pending'] = entry['pending'], None
            entry['generation'] = _uint64(entry['generation']+1, 'next generation')
            self._vault._put(conn, _name(kind, identity_id), entry, revision)

    def cancel_rotation(self, identity_id, expected_generation, kind='identity'):
        if kind not in ('identity', 'peer'): raise ValueError('Unknown credential kind')
        with self._vault._transaction() as conn:
            entry, revision = self._current(conn, kind, identity_id, expected_generation)
            entry['pending'] = None
            self._vault._put(conn, _name(kind, identity_id), entry, revision)

    def revoke(self, identity_id, expected_generation, kind='peer'):
        if kind not in ('identity', 'peer'): raise ValueError('Unknown credential kind')
        with self._vault._transaction() as conn:
            entry, revision = self._current(conn, kind, identity_id, expected_generation)
            entry['revoked'], entry['pending'] = True, None
            self._vault._put(conn, _name(kind, identity_id), entry, revision)

    def endpoint(self, local_id, peer_id):
        references = []
        with self._vault._transaction() as conn:
            values = []
            for kind, identity_id in (('identity', local_id), ('peer', peer_id)):
                name = _name(kind, identity_id)
                entry, revision = self._vault._get(conn, name)
                if entry['revoked']: raise CredentialChanged('Credential is revoked')
                _valid_time(entry['active'])
                values.append(_decode(entry['active'], private=kind == 'identity'))
                references.append({'entry': name, 'generation': entry['generation'],
                                   'fingerprint': entry['active']['fingerprint']})
        return PQTlsEndpoint(*values, session_store=self._vault,
                             credential_lease=CredentialLease(self._vault, references))
