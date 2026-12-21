"""Encrypted SQLite vault, durable epochs and acknowledged record mailboxes.

The external 32-byte wrapping key is never written by this module. SQLite
transactions protect commit ordering; complete database rollback needs an
external trusted anchor and is explicitly outside this local store's guarantees.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from coldsteel_ufn import SIV, InvalidCiphertext
from coldsteel_ufn.core import require_bytes
from coldsteel_ufn.storage import encrypt_file, decrypt_file, seal_sector, open_sector
from .core import Binding, KeyAgileSession, _object_key, _fields, _uint64, PURPOSES, RECORD_HEADER, RECORD_MAGIC, LIMIT64

APPLICATION_ID = 0x43535631
SCHEMA = 1
MAX_ENTRY_BYTES = 16 << 20
MAX_REVISION = (1 << 63)-1
HEADER_AAD = b'COLDSTEEL-vault-header-v1'


class VaultError(ValueError):
    pass


class PendingDeliveryError(VaultError):
    pass


class CredentialChanged(VaultError):
    pass


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def _encrypt(key, value, aad):
    encoded = _json(value)
    if len(encoded) > MAX_ENTRY_BYTES:
        raise VaultError('Vault entry exceeds the reference size limit')
    nonce = os.urandom(12)
    return nonce + ChaCha20Poly1305(key).encrypt(nonce, encoded, aad)


def _decrypt(key, value, aad):
    if not isinstance(value, bytes) or not 28 <= len(value) <= MAX_ENTRY_BYTES+28:
        raise VaultError('Vault authentication or format failed')
    try:
        result = json.loads(ChaCha20Poly1305(key).decrypt(value[:12], value[12:], aad))
    except (InvalidTag, ValueError, UnicodeError) as error:
        raise VaultError('Vault authentication or format failed') from error
    if not isinstance(result, dict):
        raise VaultError('Vault entry must be an object')
    return result


class Vault:
    """Local reference store; callers supply a protected, stable external KEK.

    One SQLite connection per transaction supports separate instances/processes.
    Filesystem ACLs, external-key custody and storage flush semantics remain host
    responsibilities. No password fallback, TOFU, automatic reset or key file.
    """
    def __init__(self, path, wrapping_key):
        candidate = Path(path)
        if candidate.is_symlink() or getattr(candidate, 'is_junction', lambda: False)():
            raise VaultError('Linked vault paths are not supported')
        self.path = candidate.resolve()
        self._key = require_bytes(wrapping_key, 'wrapping_key', 32)
        self._id = None
        self._closed = False

    @classmethod
    def create(cls, path, wrapping_key):
        vault = cls(path, wrapping_key)
        descriptor = os.open(vault.path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)
        # A failed/crashed initialization is retained and never silently reset.
        conn = vault._connect(initializing=True)
        try:
            conn.execute('BEGIN IMMEDIATE')
            conn.execute('CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1), envelope BLOB NOT NULL)')
            conn.execute('CREATE TABLE entries (name TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>0), envelope BLOB NOT NULL)')
            conn.execute(f'PRAGMA application_id={APPLICATION_ID}')
            conn.execute(f'PRAGMA user_version={SCHEMA}')
            vault._id = os.urandom(16)
            envelope = _encrypt(vault._key, {'schema': SCHEMA, 'vault_id': vault._id.hex()}, HEADER_AAD)
            conn.execute('INSERT INTO meta VALUES (1,?)', (envelope,))
            conn.execute('COMMIT')
        except Exception:
            if conn.in_transaction: conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return vault

    @classmethod
    def open(cls, path, wrapping_key):
        vault = cls(path, wrapping_key)
        try:
            with vault._transaction():
                pass
        except sqlite3.Error as error:
            raise VaultError('Vault is missing, unavailable or structurally invalid') from error
        return vault

    def _connect(self, initializing=False):
        if self._closed:
            raise VaultError('Vault is closed')
        conn = sqlite3.connect(self.path.as_uri()+'?mode=rw', uri=True, timeout=5,
                               isolation_level=None)
        try:
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_ENTRY_BYTES+4096)
            conn.execute('PRAGMA trusted_schema=OFF')
            mode_query = 'PRAGMA journal_mode=DELETE' if initializing else 'PRAGMA journal_mode'
            if conn.execute(mode_query).fetchone()[0].lower() != 'delete':
                raise VaultError('Required SQLite rollback journal is unavailable')
            conn.execute('PRAGMA synchronous=FULL')
            conn.execute('PRAGMA foreign_keys=ON')
            if conn.execute('PRAGMA synchronous').fetchone()[0] != 2:
                raise VaultError('Required SQLite FULL synchronization is unavailable')
            return conn
        except Exception:
            conn.close()
            raise

    def _verify_header(self, conn):
        if (conn.execute('PRAGMA application_id').fetchone()[0] != APPLICATION_ID
                or conn.execute('PRAGMA user_version').fetchone()[0] != SCHEMA):
            raise VaultError('Unknown or uninitialized vault schema')
        row = conn.execute('SELECT envelope FROM meta WHERE id=1').fetchone()
        if row is None: raise VaultError('Vault header is missing')
        header = _decrypt(self._key, row[0], HEADER_AAD)
        try:
            identity = bytes.fromhex(header['vault_id'])
            if header['schema'] != SCHEMA or len(identity) != 16:
                raise ValueError('Invalid header')
        except (ValueError, KeyError, TypeError) as error:
            raise VaultError('Vault header is invalid') from error
        if self._id is not None and identity != self._id:
            raise VaultError('Vault identity changed')
        self._id = identity

    @contextmanager
    def _transaction(self):
        conn = self._connect()
        try:
            conn.execute('BEGIN IMMEDIATE')
            self._verify_header(conn)
            yield conn
            conn.execute('COMMIT')
        except Exception:
            if conn.in_transaction: conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()

    def _aad(self, name, revision):
        if (not isinstance(name, str) or not 1 <= len(name) <= 256
                or type(revision) is not int or not 1 <= revision <= MAX_REVISION):
            raise VaultError('Invalid vault entry identity or revision')
        return _fields(b'COLDSTEEL-vault-entry-v1', self._id, name.encode('ascii'), struct.pack('>Q', revision))

    def _get(self, conn, name):
        row = conn.execute('SELECT revision,envelope FROM entries WHERE name=?', (name,)).fetchone()
        if row is None: raise VaultError('Required vault entry is missing')
        return _decrypt(self._key, row[1], self._aad(name, row[0])), row[0]

    def _put(self, conn, name, value, revision=None):
        next_revision = 1 if revision is None else revision+1
        envelope = _encrypt(self._key, value, self._aad(name, next_revision))
        if revision is None:
            try:
                conn.execute('INSERT INTO entries VALUES (?,?,?)', (name, next_revision, envelope))
            except sqlite3.IntegrityError as error:
                raise VaultError('Vault entry already exists or violates its schema') from error
        else:
            changed = conn.execute('UPDATE entries SET revision=?,envelope=? WHERE name=? AND revision=?',
                (next_revision, envelope, name, revision)).rowcount
            if changed != 1: raise VaultError('Concurrent vault update failed')

    def _validate_refs(self, conn, references):
        if references:
            from .credentials import validate_references
            validate_references(self, conn, references)

    @property
    def credentials(self):
        from .credentials import CredentialStore
        return CredentialStore(self)

    def endpoint(self, local_id, peer_id):
        return self.credentials.endpoint(local_id, peer_id)

    def persist_session(self, session, credential_lease=None):
        if (not isinstance(session, KeyAgileSession) or session._closed
                or session._epoch != 0 or session._slots):
            raise VaultError('Only a fresh, unused key-agile session can be persisted')
        if credential_lease is None or credential_lease.vault is not self or len(credential_lease.references) != 2:
            raise VaultError('Durable establishment requires this vault\'s managed credential lease')
        references = credential_lease.references
        binding = session._binding
        name = _session_name(binding.session_id, session._role)
        value = {'binding': {key: getattr(binding, key).hex() for key in
            ('protocol_id','session_id','initiator_id','responder_id','transcript_sha384')},
            'role': session._role, 'root': session._root.hex(), 'epoch': 0,
            'max_slots': min(session._limit, 64), 'slots': {}, 'domains': {},
            'credential_refs': references, 'retired': False}
        try:
            with self._transaction() as conn:
                self._validate_refs(conn, references)
                self._put(conn, name, value)
        finally:
            session.close()
        return DurableSession(self, binding.session_id, session._role)

    def list_sessions(self):
        with self._transaction() as conn:
            result = []
            for (name,) in conn.execute("SELECT name FROM entries WHERE name LIKE 'session/%' ORDER BY name"):
                state, revision = self._get(conn, name)
                result.append({'session_id': state['binding']['session_id'], 'role': state['role'],
                               'epoch': state['epoch'], 'retired': state['retired']})
            return result

    def resume_session(self, session_id, role):
        session = DurableSession(self, session_id, role)
        with session._state():
            pass
        return session

    def rekey(self, new_wrapping_key):
        new_key = require_bytes(new_wrapping_key, 'new_wrapping_key', 32)
        if new_key == self._key: raise VaultError('The replacement wrapping key must differ')
        with self._transaction() as conn:
            names = [row[0] for row in conn.execute('SELECT name FROM entries ORDER BY name')]
            for name in names:
                value, revision = self._get(conn, name)
                envelope = _encrypt(new_key, value, self._aad(name, revision+1))
                conn.execute('UPDATE entries SET revision=?,envelope=? WHERE name=?', (revision+1, envelope, name))
            header = _encrypt(new_key, {'schema': SCHEMA, 'vault_id': self._id.hex()}, HEADER_AAD)
            conn.execute('UPDATE meta SET envelope=? WHERE id=1', (header,))
        self._key = new_key

    def close(self):
        self._closed = True
        self._key = None


def _session_name(session_id, role):
    identity = require_bytes(session_id, 'session_id', 32)
    if role not in ('initiator', 'responder'): raise ValueError('Invalid role')
    return 'session/'+role+'/'+identity.hex()


@dataclass(frozen=True)
class DurableHandle:
    vault_id: bytes
    session_id: bytes
    role: str
    epoch: int
    token: bytes

    def __post_init__(self):
        object.__setattr__(self, 'vault_id', require_bytes(self.vault_id, 'vault_id', 16))
        object.__setattr__(self, 'session_id', require_bytes(self.session_id, 'session_id', 32))
        object.__setattr__(self, 'token', require_bytes(self.token, 'token', 16))
        _uint64(self.epoch, 'epoch')
        if self.role not in ('initiator', 'responder'): raise ValueError('Invalid handle role')


class DurableSession:
    """Transactional record state with explicit durable outbox/inbox acknowledgments."""
    def __init__(self, vault, session_id, role):
        self._vault = vault
        self._id = require_bytes(session_id, 'session_id', 32)
        self._role = role
        self._name = _session_name(self._id, role)
        self._closed = False

    @contextmanager
    def _state(self, write=False):
        if self._closed: raise VaultError('Session object is closed')
        with self._vault._transaction() as conn:
            state, revision = self._vault._get(conn, self._name)
            if state['retired']: raise VaultError('Session is retired')
            self._vault._validate_refs(conn, state['credential_refs'])
            yield state
            if write: self._vault._put(conn, self._name, state, revision)

    @property
    def epoch(self):
        with self._state() as state: return state['epoch']

    @property
    def binding(self):
        with self._state() as state:
            return Binding(**{key: bytes.fromhex(value) for key,value in state['binding'].items()})

    def _handle(self, state, token):
        return DurableHandle(self._vault._id, self._id, self._role, state['epoch'], bytes.fromhex(token))

    def _slot(self, state, handle, purpose=None, direction=None):
        if (not isinstance(handle, DurableHandle) or handle.vault_id != self._vault._id
                or handle.session_id != self._id or handle.role != self._role
                or handle.epoch != state['epoch']):
            raise VaultError('Invalid or stale durable handle')
        slot = state['slots'].get(handle.token.hex())
        if slot is None or slot['revoked']: raise VaultError('Unknown or revoked durable handle')
        if ((purpose is not None and slot['purpose'] != purpose)
                or (direction is not None and slot['direction'] != direction)):
            raise PermissionError('Handle does not authorize this operation')
        return slot

    def create_handle(self, purpose, direction, context=b''):
        if purpose not in PURPOSES or direction not in ('send', 'receive'):
            raise ValueError('Unsupported purpose or direction')
        ctx = require_bytes(context, 'context')
        if len(ctx) > 1024: raise ValueError('Context exceeds reference limit')
        identity = hashlib.sha256(_fields(purpose.encode(), direction.encode(), ctx)).hexdigest()
        with self._state(True) as state:
            if identity in state['domains']: raise VaultError('Domain already exists; resume its handle')
            if len(state['domains']) >= state['max_slots']: raise VaultError('Epoch domain limit reached')
            token = os.urandom(16).hex()
            while token in state['slots']: token = os.urandom(16).hex()
            state['domains'][identity] = token
            state['slots'][token] = {'purpose': purpose, 'direction': direction, 'context': ctx.hex(),
                'revoked': False, 'sequence': 0, 'outbox': None, 'inbox': None}
            result = self._handle(state, token)
        return result

    def resume_handle(self, purpose, direction, context=b''):
        ctx = require_bytes(context, 'context')
        identity = hashlib.sha256(_fields(purpose.encode(), direction.encode(), ctx)).hexdigest()
        with self._state() as state:
            token = state['domains'].get(identity)
            if token is None: raise VaultError('Durable domain is missing')
            result = self._handle(state, token)
            self._slot(state, result)
        return result

    def _engine(self, state, slot):
        binding = Binding(**{key: bytes.fromhex(value) for key,value in state['binding'].items()})
        forward = (self._role == 'initiator') == (slot['direction'] == 'send')
        wire = b'initiator-to-responder' if forward else b'responder-to-initiator'
        key, encoded = _object_key(bytes.fromhex(state['root']), binding, state['epoch'],
            slot['purpose'], wire, bytes.fromhex(slot['context']))
        return key, SIV(key, context=encoded)

    def seal_record(self, handle, plaintext, aad=()):
        plain = require_bytes(plaintext, 'plaintext')
        if len(plain) > 65536: raise ValueError('Record exceeds reference limit')
        values = SIV._aad(aad)
        if len(values) > 125: raise ValueError('Too many AAD components')
        request = hashlib.sha256(_fields(plain, *values)).hexdigest()
        with self._state(True) as state:
            slot = self._slot(state, handle, 'records', 'send')
            if slot['outbox'] is not None:
                if slot['outbox']['request'] != request:
                    raise PendingDeliveryError('A previous record awaits acknowledgment')
                result = bytes.fromhex(slot['outbox']['record'])
            else:
                sequence = slot['sequence']
                if sequence >= LIMIT64: raise VaultError('Record sequence exhausted')
                header = RECORD_HEADER.pack(RECORD_MAGIC, 1, state['epoch'], sequence)
                key, engine = self._engine(state, slot)
                result = header + engine.seal(plain, (header,)+values)
                slot['sequence'] += 1
                slot['outbox'] = {'sequence': sequence, 'request': request, 'record': result.hex()}
        return result

    def pending_record(self, handle):
        with self._state() as state:
            slot = self._slot(state, handle, 'records', 'send')
            pending = slot['outbox']
            return None if pending is None else (pending['sequence'], bytes.fromhex(pending['record']))

    def acknowledge_sent(self, handle, sequence):
        _uint64(sequence, 'sequence')
        with self._state(True) as state:
            slot = self._slot(state, handle, 'records', 'send')
            if slot['outbox'] is None or slot['outbox']['sequence'] != sequence:
                raise VaultError('No matching pending output')
            slot['outbox'] = None

    def open_record(self, handle, record, aad=()):
        data = require_bytes(record, 'record')
        if len(data) < RECORD_HEADER.size+16: raise InvalidCiphertext('Record verification failed')
        header = data[:RECORD_HEADER.size]
        magic, version, epoch, sequence = RECORD_HEADER.unpack(header)
        values = SIV._aad(aad)
        if len(values) > 125: raise ValueError('Too many AAD components')
        with self._state(True) as state:
            slot = self._slot(state, handle, 'records', 'receive')
            if (magic != RECORD_MAGIC or version != 1 or epoch != state['epoch']
                    or sequence != slot['sequence'] or sequence >= LIMIT64):
                raise InvalidCiphertext('Record verification failed')
            if slot['inbox'] is not None:
                raise PendingDeliveryError('A prior accepted plaintext awaits application acknowledgment')
            key, engine = self._engine(state, slot)
            plaintext = engine.open(data[RECORD_HEADER.size:], (header,)+values)
            slot['sequence'] += 1
            slot['inbox'] = {'sequence': sequence, 'plaintext': plaintext.hex()}
        return plaintext

    def pending_plaintext(self, handle):
        with self._state() as state:
            pending = self._slot(state, handle, 'records', 'receive')['inbox']
            return None if pending is None else (pending['sequence'], bytes.fromhex(pending['plaintext']))

    def acknowledge_received(self, handle, sequence):
        _uint64(sequence, 'sequence')
        with self._state(True) as state:
            slot = self._slot(state, handle, 'records', 'receive')
            if slot['inbox'] is None or slot['inbox']['sequence'] != sequence:
                raise VaultError('No matching pending delivery')
            slot['inbox'] = None

    def revoke(self, handle):
        with self._state(True) as state:
            slot = self._slot(state, handle)
            if slot['inbox'] is not None or slot['outbox'] is not None:
                raise PendingDeliveryError('Resolve pending deliveries before revocation')
            slot['revoked'] = True

    def rotate(self, next_epoch):
        _uint64(next_epoch, 'next_epoch')
        with self._state(True) as state:
            if next_epoch != state['epoch']+1: raise VaultError('Epochs must advance by exactly one')
            if any(slot['inbox'] is not None or slot['outbox'] is not None for slot in state['slots'].values()):
                raise PendingDeliveryError('Resolve pending deliveries before epoch rotation')
            if any(not slot['revoked'] and slot['purpose'] in ('files', 'sectors') for slot in state['slots'].values()):
                raise PendingDeliveryError('Migrate storage data and revoke its handles before epoch rotation')
            state['epoch'], state['slots'], state['domains'] = next_epoch, {}, {}

    def retire(self):
        with self._state(True) as state:
            if any(slot['inbox'] is not None or slot['outbox'] is not None for slot in state['slots'].values()):
                raise PendingDeliveryError('Resolve pending deliveries before retirement')
            if any(not slot['revoked'] and slot['purpose'] in ('files', 'sectors') for slot in state['slots'].values()):
                raise PendingDeliveryError('Migrate storage data and revoke its handles before retirement')
            state['retired'] = True

    def _storage_operation(self, handle, purpose, direction, function, *args, **kwargs):
        with self._state() as state:
            slot = self._slot(state, handle, purpose, direction)
            key, engine = self._engine(state, slot)
            result = function(*args, key=key, **kwargs)
        return result

    def encrypt_file(self, handle, source, destination, chunk_size=4096, overwrite=False):
        return self._storage_operation(handle, 'files', 'send', encrypt_file, source, destination,
                                       chunk_size=chunk_size, overwrite=overwrite)

    def decrypt_file(self, handle, source, destination, overwrite=False):
        return self._storage_operation(handle, 'files', 'receive', decrypt_file, source, destination, overwrite=overwrite)

    def seal_sector(self, handle, volume_id, lba, generation, plaintext):
        return self._storage_operation(handle, 'sectors', 'send', seal_sector,
            volume_id=volume_id, lba=lba, generation=generation, plaintext=plaintext)

    def open_sector(self, handle, volume_id, lba, expected_generation, record):
        return self._storage_operation(handle, 'sectors', 'receive', open_sector,
            volume_id=volume_id, lba=lba, expected_generation=expected_generation, record=record)

    def close(self):
        self._closed = True
