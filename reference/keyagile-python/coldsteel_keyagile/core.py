"""Key handles and epoch lifecycle over the existing COLDSTEEL-UFN engine.

The caller supplies a 32-byte secret and peer/transcript binding from an external
authenticated protocol. Accepting these inputs does not authenticate anyone.
No handshake, KEM, signature, credential validation or key store is implemented.
"""
from dataclasses import dataclass, field
import os
import struct

from Crypto.Hash import SHA384
from Crypto.Protocol.KDF import HKDF

from coldsteel_ufn import PROFILE as UFN_PROFILE, SIV, InvalidCiphertext
from coldsteel_ufn.core import require_bytes
from coldsteel_ufn.storage import encrypt_file, decrypt_file, seal_sector, open_sector

PROFILE = 'COLDSTEEL-KEYAGILE-UFN-v1'
DOMAIN = PROFILE.encode('ascii')
RECORD_HEADER = struct.Struct('>8sHQQ')
RECORD_MAGIC = b'CSKA0001'
LIMIT64 = 1 << 64
PURPOSES = ('records', 'files', 'sectors')


def _uint64(value, name):
    if type(value) is not int or not 0 <= value < LIMIT64:
        raise ValueError(name + ' must be an unsigned 64-bit integer')
    return value


def _fields(*values):
    return b''.join(struct.pack('>I', len(value)) + value for value in values)


def _object_key(root, binding, epoch, purpose, wire, context):
    encoded = _fields(DOMAIN, UFN_PROFILE.encode('ascii'), b'object-key',
                      binding.encode(), struct.pack('>Q', epoch),
                      purpose.encode('ascii'), wire, context)
    return HKDF(root, 32, struct.pack('>Q', epoch), SHA384, context=encoded), encoded


@dataclass(frozen=True)
class Binding:
    """Public external-protocol binding, not a proof of authentication."""
    protocol_id: bytes
    session_id: bytes
    initiator_id: bytes
    responder_id: bytes
    transcript_sha384: bytes

    def __post_init__(self):
        for name in ('protocol_id', 'session_id', 'initiator_id', 'responder_id', 'transcript_sha384'):
            object.__setattr__(self, name, require_bytes(getattr(self, name), name))
        if not 1 <= len(self.protocol_id) <= 128:
            raise ValueError('protocol_id must contain 1..128 bytes')
        if len(self.session_id) != 32 or len(self.transcript_sha384) != 48:
            raise ValueError('session_id/transcript_sha384 require 32/48 bytes')
        if any(not 1 <= len(value) <= 256 for value in (self.initiator_id, self.responder_id)):
            raise ValueError('Peer identifiers must contain 1..256 bytes')
        if self.initiator_id == self.responder_id:
            raise ValueError('Peer identifiers must be distinct')

    def encode(self):
        return _fields(DOMAIN, UFN_PROFILE.encode('ascii'), self.protocol_id,
                       self.session_id, self.initiator_id, self.responder_id,
                       self.transcript_sha384)


@dataclass(frozen=True)
class KeyHandle:
    """Opaque local capability token; not a protected-hardware key slot."""
    token: bytes

    def __post_init__(self):
        object.__setattr__(self, 'token', require_bytes(self.token, 'handle', 16))


class UnknownKeyHandle(ValueError):
    pass


@dataclass(repr=False)
class _Slot:
    key: bytes = field(repr=False)
    purpose: str
    direction: str
    records: SIV = field(repr=False)
    sequence: int = 0


class KeyAgileSession:
    """Single-threaded in-memory reference, with explicit external trust input.

    Handles and replay counters are process-local. Rotation discards handles but
    does not supply forward secrecy, durable antirollback state or zeroization.
    """
    def __init__(self, established_secret, binding, role, max_slots=64):
        secret = require_bytes(established_secret, 'established_secret', 32)
        if not isinstance(binding, Binding):
            raise TypeError('binding must be a Binding')
        if role not in ('initiator', 'responder'):
            raise ValueError('role must be initiator or responder')
        if type(max_slots) is not int or not 1 <= max_slots <= 4096:
            raise ValueError('max_slots must be an integer in 1..4096')
        self._binding = binding
        self._role = role
        self._limit = max_slots
        self._epoch = 0
        self._slots = {}
        self._seen = set()
        self._closed = False
        encoded = binding.encode()
        salt = SHA384.new(_fields(DOMAIN, b'session-salt', encoded)).digest()
        self._root = HKDF(secret, 32, salt, SHA384, context=_fields(DOMAIN, b'session-root', encoded))

    @property
    def epoch(self):
        return self._epoch

    def _live(self):
        if self._closed:
            raise RuntimeError('Session is closed')

    def create_handle(self, purpose, direction, context=b''):
        self._live()
        if purpose not in PURPOSES or direction not in ('send', 'receive'):
            raise ValueError('Unsupported purpose or direction')
        ctx = require_bytes(context, 'context')
        if len(ctx) > 1024:
            raise ValueError('Context exceeds reference limit')
        initiator_sends = (self._role == 'initiator') == (direction == 'send')
        wire = b'initiator-to-responder' if initiator_sends else b'responder-to-initiator'
        identity = (purpose, wire, ctx)
        if identity in self._seen:
            raise ValueError('This key domain was already used in the current epoch')
        # Bound both live slots and remembered domains, including revoked ones.
        if len(self._seen) >= self._limit:
            raise ValueError('Epoch key-domain limit reached')
        key, encoded = _object_key(self._root, self._binding, self._epoch, purpose, wire, ctx)
        token = os.urandom(16)
        while token in self._slots:
            token = os.urandom(16)
        handle = KeyHandle(token)
        self._slots[token] = _Slot(key, purpose, direction, SIV(key, context=encoded))
        self._seen.add(identity)
        return handle

    def _slot(self, handle, purpose, direction):
        self._live()
        if not isinstance(handle, KeyHandle):
            raise TypeError('handle must be a KeyHandle')
        slot = self._slots.get(handle.token)
        if slot is None:
            raise UnknownKeyHandle('Unknown or revoked key handle')
        if slot.purpose != purpose or slot.direction != direction:
            raise PermissionError('Key handle does not authorize this operation')
        return slot

    def revoke(self, handle):
        self._live()
        if not isinstance(handle, KeyHandle):
            raise TypeError('handle must be a KeyHandle')
        if self._slots.pop(handle.token, None) is None:
            raise UnknownKeyHandle('Unknown or revoked key handle')

    def rotate(self, next_epoch):
        self._live()
        next_epoch = _uint64(next_epoch, 'next_epoch')
        if next_epoch != self._epoch + 1:
            raise ValueError('Epochs must advance by exactly one')
        self._slots.clear()
        self._seen.clear()
        self._epoch = next_epoch

    def close(self):
        self._slots.clear()
        self._seen.clear()
        self._root = None
        self._closed = True

    def seal_record(self, handle, plaintext, aad=()):
        slot = self._slot(handle, 'records', 'send')
        if slot.sequence >= LIMIT64:
            raise ValueError('Record sequence exhausted')
        values = SIV._aad(aad)
        if len(values) > 125:
            raise ValueError('At most 125 user AAD components are supported')
        header = RECORD_HEADER.pack(RECORD_MAGIC, 1, self._epoch, slot.sequence)
        record = slot.records.seal(plaintext, (header,) + values)
        slot.sequence += 1
        return header + record

    def open_record(self, handle, record, aad=()):
        slot = self._slot(handle, 'records', 'receive')
        data = require_bytes(record, 'record')
        if len(data) < RECORD_HEADER.size + 16:
            raise InvalidCiphertext('Record verification failed')
        header = data[:RECORD_HEADER.size]
        magic, version, epoch, sequence = RECORD_HEADER.unpack(header)
        if (magic != RECORD_MAGIC or version != 1 or epoch != self._epoch
                or sequence != slot.sequence or slot.sequence >= LIMIT64):
            raise InvalidCiphertext('Record verification failed')
        values = SIV._aad(aad)
        if len(values) > 125:
            raise ValueError('At most 125 user AAD components are supported')
        plaintext = slot.records.open(data[RECORD_HEADER.size:], (header,) + values)
        slot.sequence += 1
        return plaintext

    def encrypt_file(self, handle, source, destination, chunk_size=4096, overwrite=False):
        slot = self._slot(handle, 'files', 'send')
        return encrypt_file(source, destination, slot.key, chunk_size, overwrite)

    def decrypt_file(self, handle, source, destination, overwrite=False):
        slot = self._slot(handle, 'files', 'receive')
        return decrypt_file(source, destination, slot.key, overwrite)

    def seal_sector(self, handle, volume_id, lba, generation, plaintext):
        slot = self._slot(handle, 'sectors', 'send')
        return seal_sector(slot.key, volume_id, lba, generation, plaintext)

    def open_sector(self, handle, volume_id, lba, expected_generation, record):
        slot = self._slot(handle, 'sectors', 'receive')
        return open_sector(slot.key, volume_id, lba, expected_generation, record)
