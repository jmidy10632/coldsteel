"""Opaque, bucket-padded files using the public libsodium secretstream API."""
import os
from pathlib import Path
import struct

import nacl.bindings as sodium
from nacl.exceptions import CryptoError

from .common import (CELL_BYTES, MAX_BYTES, PrivacyError, assert_snapshot,
                     bucket_cells, context_hash, pad_cell, private_output,
                     read_exact, regular_snapshot, size_guard, io_path)

PROFILE = 'COLDSTEEL-OPAQUE-SECRETSTREAM-4096-v1'
HEADER_BYTES = sodium.crypto_secretstream_xchacha20poly1305_HEADERBYTES
OVERHEAD_BYTES = sodium.crypto_secretstream_xchacha20poly1305_ABYTES
RECORD_BYTES = CELL_BYTES + OVERHEAD_BYTES
KEY_BYTES = sodium.crypto_secretstream_xchacha20poly1305_KEYBYTES
MESSAGE = sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE
FINAL = sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL
MANIFEST = struct.Struct('>8sQ32s')
MAGIC = b'CSOPAQ01'  # Encrypted inside the first secretstream message.


def _key(key):
    if not isinstance(key, bytes) or len(key) != KEY_BYTES:
        raise ValueError('A separate 32-byte binary outer key is required')
    return key


def _ad(binding, index):
    return PROFILE.encode('ascii') + binding + struct.pack('>Q', index)


def encoded_size(size):
    return HEADER_BYTES + (1 + bucket_cells(size)) * RECORD_BYTES


def seal_file(source, destination, key, context=b'', *, journal=None):
    key, binding = _key(key), context_hash(context)
    with io_path(source).open('rb') as reader:
        snapshot = regular_snapshot(reader)
        size = snapshot[0]
        cells = bucket_cells(size)
        state = sodium.crypto_secretstream_xchacha20poly1305_state()
        header = sodium.crypto_secretstream_xchacha20poly1305_init_push(state, key)
        with (private_output(destination) if journal is None else private_output(destination,journal=journal)) as writer:
            writer.write(header)
            manifest = pad_cell(MANIFEST.pack(MAGIC, size, binding))
            writer.write(sodium.crypto_secretstream_xchacha20poly1305_push(
                state, manifest, _ad(binding, 0), MESSAGE))
            remaining = size
            for index in range(cells):
                length = min(remaining, CELL_BYTES)
                data = read_exact(reader, length)
                remaining -= length
                tag = FINAL if index == cells - 1 else MESSAGE
                writer.write(sodium.crypto_secretstream_xchacha20poly1305_push(
                    state, pad_cell(data), _ad(binding, index + 1), tag))
            if remaining or reader.read(1):
                raise PrivacyError('Input changed during processing')
            assert_snapshot(reader, snapshot)
    return {'profile': PROFILE, 'input_bytes': size, 'output_bytes': encoded_size(size),
            'data_cells': cells, 'public_header_bytes': HEADER_BYTES}


def open_file(source, destination, key, context=b'', *, journal=None):
    key, binding = _key(key), context_hash(context)
    with io_path(source).open('rb') as reader:
        # The encoded object can exceed MAX_BYTES due to padding. Bound it
        # before native parsing, without treating its stored size as plaintext.
        total = os.fstat(reader.fileno()).st_size
        if total > encoded_size(MAX_BYTES):
            raise PrivacyError('Input exceeds the configured work limit')
        header = read_exact(reader, HEADER_BYTES)
        state = sodium.crypto_secretstream_xchacha20poly1305_state()
        try:
            sodium.crypto_secretstream_xchacha20poly1305_init_pull(state, header, key)
            manifest, tag = sodium.crypto_secretstream_xchacha20poly1305_pull(
                state, read_exact(reader, RECORD_BYTES), _ad(binding, 0))
            if tag != MESSAGE or len(manifest) != CELL_BYTES:
                raise PrivacyError('Incomplete or invalid object')
            magic, size, stored_binding = MANIFEST.unpack_from(manifest)
            if magic != MAGIC or stored_binding != binding:
                raise PrivacyError('Incomplete or invalid object')
            size_guard(size)
            cells = bucket_cells(size)
            if total != encoded_size(size):
                raise PrivacyError('Incomplete or invalid object')
            with (private_output(destination) if journal is None else private_output(destination,journal=journal)) as writer:
                remaining = size
                for index in range(cells):
                    data, tag = sodium.crypto_secretstream_xchacha20poly1305_pull(
                        state, read_exact(reader, RECORD_BYTES), _ad(binding, index + 1))
                    expected = FINAL if index == cells - 1 else MESSAGE
                    if tag != expected or len(data) != CELL_BYTES:
                        raise PrivacyError('Incomplete or invalid object')
                    length = min(remaining, CELL_BYTES)
                    writer.write(data[:length])
                    remaining -= length
                if remaining or reader.read(1):
                    raise PrivacyError('Incomplete or invalid object')
        except CryptoError as error:
            raise PrivacyError('Incomplete or invalid object') from error
    return {'profile': PROFILE, 'input_bytes': total, 'output_bytes': size,
            'data_cells': cells}
