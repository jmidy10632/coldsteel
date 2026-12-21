"""Subprocess crash fixture. Parameters are public test fixtures read on stdin."""
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT.parent/'ufn-python')]
from coldsteel_keyagile.durable import Vault

value = json.load(sys.stdin)
vault = Vault.open(value['path'], bytes.fromhex(value['key']))
session = vault.resume_session(bytes.fromhex(value['session_id']), value['role'])
if value['action'] == 'uncommitted':
    conn = vault._connect()
    conn.execute('BEGIN IMMEDIATE')
    vault._verify_header(conn)
    state, revision = vault._get(conn, session._name)
    state['epoch'] = 99
    vault._put(conn, session._name, state, revision)
    os._exit(73)
handle = session.resume_handle('records', value['direction'], b'test-channel')
if value['action'] == 'send':
    session.seal_record(handle, b'public crash fixture')
elif value['action'] == 'receive':
    session.open_record(handle, bytes.fromhex(value['record']))
else:
    raise ValueError('Unknown crash fixture')
os._exit(73)
