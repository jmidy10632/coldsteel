"""Offline loopback fixture. This is not an authenticated handshake."""
import argparse
import json
import os
from pathlib import Path

from Crypto.Hash import SHA384
from coldsteel_ufn import InvalidCiphertext
from .core import Binding, KeyAgileSession, UnknownKeyHandle, PROFILE


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('demo', 'pq-demo', 'durable-demo'))
    parser.add_argument('--work-dir', type=Path, default=Path.cwd()/'work/coldsteel-durable-demo')
    args = parser.parse_args()
    if args.command == 'durable-demo':
        from .durable_demo import demo as durable_demo
        result = durable_demo(args.work_dir)
        print(json.dumps(result, indent=2))
        return 0 if all(value for value in result.values() if type(value) is bool) else 1
    if args.command == 'pq-demo':
        try:
            from .pqtls import demo as pq_demo
        except ImportError as error:
            parser.exit(1, 'PQ demo requires requirements-pq.txt: ' + str(error) + '\n')
        result = pq_demo()
        print(json.dumps(result, indent=2))
        return 0 if result['matching_bindings'] and result['key_agile_record_round_trip'] else 1
    binding = Binding(b'offline-fixture/v1', os.urandom(32), b'initiator', b'responder',
                      SHA384.new(b'No network establishment performed').digest())
    secret = os.urandom(32)
    alice = KeyAgileSession(secret, binding, 'initiator')
    bob = KeyAgileSession(secret, binding, 'responder')
    try:
        outgoing = alice.create_handle('records', 'send', b'demo')
        incoming = bob.create_handle('records', 'receive', b'demo')
        encoded = alice.seal_record(outgoing, b'COLDSTEEL key-agility fixture', (b'demo-header',))
        recovered = bob.open_record(incoming, encoded, (b'demo-header',))
        replay_rejected = False
        try:
            bob.open_record(incoming, encoded, (b'demo-header',))
        except InvalidCiphertext:
            replay_rejected = True
        alice.rotate(1)
        bob.rotate(1)
        revoked = False
        try:
            alice.seal_record(outgoing, b'old handle')
        except UnknownKeyHandle:
            revoked = True
        next_out = alice.create_handle('records', 'send', b'demo')
        next_in = bob.create_handle('records', 'receive', b'demo')
        next_record = alice.seal_record(next_out, b'epoch one')
        next_ok = bob.open_record(next_in, next_record) == b'epoch one'
        result = {'profile': PROFILE, 'establishment': 'offline fixture; no handshake or peer authentication',
                  'record_round_trip': recovered == b'COLDSTEEL key-agility fixture',
                  'replay_rejected': replay_rejected, 'old_handle_rejected': revoked,
                  'epoch_one_round_trip': next_ok}
        print(json.dumps(result, indent=2))
        return 0 if all(result[k] for k in ('record_round_trip', 'replay_rejected', 'old_handle_rejected', 'epoch_one_round_trip')) else 1
    finally:
        alice.close()
        bob.close()


if __name__ == '__main__':
    raise SystemExit(main())
