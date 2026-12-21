"""Durability, managed credential lifecycle and integration regressions."""
import argparse
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT.parent/'ufn-python')]
from coldsteel_ufn import InvalidCiphertext
from coldsteel_keyagile.durable import Vault, VaultError, PendingDeliveryError, CredentialChanged, LIMIT64
from coldsteel_keyagile.pqtls import establish_pair, EstablishmentError

WORK = Path.cwd()/'work/coldsteel-durable-tests'


class DurableTests(unittest.TestCase):
    def setUp(self):
        WORK.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(prefix='durable-case-', dir=WORK)
        self.folder = Path(self.temporary.name).resolve()
        assert self.folder.is_relative_to(WORK.resolve()) and self.folder != WORK.resolve()
        self.key_a, self.key_b = bytes(range(32)), bytes(range(32,64))
        self.alice, self.bob = b'urn:coldsteel:peer:alice', b'urn:coldsteel:peer:bob'
        self.a = Vault.create(self.folder/'alice.db', self.key_a)
        self.b = Vault.create(self.folder/'bob.db', self.key_b)
        self.resources = [self.a, self.b]
        self.ap = self.a.credentials.enroll(self.alice, 'initiator')
        self.bp = self.b.credentials.enroll(self.bob, 'responder')
        self.a.credentials.provision_peer(self.bp, self.bp.fingerprint)
        self.b.credentials.provision_peer(self.ap, self.ap.fingerprint)

    def tearDown(self):
        for item in reversed(self.resources): item.close()
        self.temporary.cleanup()

    def pair(self):
        first, second = self.a.endpoint(self.alice, self.bob), self.b.endpoint(self.bob, self.alice)
        self.resources.extend((first, second))
        a, b = establish_pair(first, second)
        self.resources.extend((a.session, b.session))
        return a.session, b.session, a.binding.session_id

    def handles(self, a, b, purpose='records'):
        return a.create_handle(purpose,'send',b'test-channel'), b.create_handle(purpose,'receive',b'test-channel')

    def reopen(self, path, key):
        vault = Vault.open(path, key)
        self.resources.append(vault)
        return vault

    def crash(self, sid, action, role='initiator', record=None):
        value = {'path': str(self.a.path if role == 'initiator' else self.b.path),
            'key': (self.key_a if role == 'initiator' else self.key_b).hex(),
            'session_id': sid.hex(), 'role': role, 'action': action,
            'direction': 'send' if role == 'initiator' else 'receive'}
        if record is not None: value['record'] = record.hex()
        done = subprocess.run([sys.executable,'-B',str(ROOT/'tests/durable_worker.py')],
            input=json.dumps(value), capture_output=True, text=True, timeout=10)
        self.assertEqual(done.returncode,73,done.stderr)

    def test_01_encrypted_vault_and_wrong_wrapping_key(self):
        private = self.ap.certificate.public_bytes(serialization.Encoding.DER)
        self.assertNotIn(private,self.a.path.read_bytes())
        with self.assertRaises(VaultError): Vault.open(self.a.path,bytes(32))
        with self.assertRaises(FileExistsError): Vault.create(self.a.path,self.key_a)

    def test_02_explicit_peer_confirmation_and_duplicate_provisioning(self):
        with self.assertRaises(VaultError): self.a.credentials.provision_peer(self.bp,bytes(32))
        with self.assertRaises(VaultError): self.a.credentials.provision_peer(self.bp,self.bp.fingerprint)
        self.assertEqual(self.a.credentials.status(self.bob,'peer')['generation'],1)

    def test_03_staged_identity_and_peer_rotation(self):
        a,b,sid=self.pair()
        replacement=self.a.credentials.stage_identity_rotation(self.alice,1)
        self.b.credentials.stage_peer_rotation(replacement,replacement.fingerprint,1,self.ap.fingerprint)
        self.a.credentials.activate_rotation(self.alice,1)
        self.b.credentials.activate_rotation(self.alice,1,'peer')
        with self.assertRaises(CredentialChanged): self.a.resume_session(sid,'initiator')
        with self.assertRaises(CredentialChanged): b.create_handle('records','receive')
        a,b,other=self.pair()
        self.assertNotEqual(sid,other)
        send,receive=self.handles(a,b)
        self.assertEqual(b.open_record(receive,a.seal_record(send,b'rotated')),b'rotated')

    def test_04_rotation_compare_and_swap_and_cancel(self):
        self.a.credentials.stage_identity_rotation(self.alice,1)
        with self.assertRaises(VaultError): self.a.credentials.stage_identity_rotation(self.alice,1)
        with self.assertRaises(CredentialChanged): self.a.credentials.activate_rotation(self.alice,2)
        self.a.credentials.cancel_rotation(self.alice,1)
        self.assertIsNone(self.a.credentials.status(self.alice)['pending_fingerprint'])
        with self.assertRaises(VaultError): self.a.credentials.activate_rotation(self.alice,1)

    def test_05_revocation_and_cached_endpoint_authorization(self):
        first=self.a.endpoint(self.alice,self.bob)
        second=self.b.endpoint(self.bob,self.alice)
        self.resources.extend((first,second))
        self.a.credentials.revoke(self.bob,1)
        with self.assertRaises(EstablishmentError): establish_pair(first,second)
        with self.assertRaises(CredentialChanged): self.a.endpoint(self.alice,self.bob)

    def test_06_expiry_rechecked_for_managed_data_operations(self):
        a,b,sid=self.pair()
        with patch('coldsteel_keyagile.credentials.datetime') as clock:
            clock.now.return_value=datetime.now(timezone.utc)+timedelta(days=366)
            with self.assertRaises(CredentialChanged): a.create_handle('records','send')

    def test_07_atomic_wrapping_key_rotation(self):
        a,b,sid=self.pair()
        send,receive=self.handles(a,b)
        new_key=bytes(reversed(range(32)))
        alias=self.reopen(self.a.path,self.key_a)
        self.a.rekey(new_key)
        with self.assertRaises(VaultError): alias.list_sessions()
        with self.assertRaises(VaultError): Vault.open(self.a.path,self.key_a)
        fresh=self.reopen(self.a.path,new_key).resume_session(sid,'initiator')
        self.resources.append(fresh)
        self.assertEqual(b.open_record(receive,fresh.seal_record(send,b'new KEK')),b'new KEK')

    def test_08_outbox_restart_and_idempotent_retry(self):
        a,b,sid=self.pair()
        send,receive=self.handles(a,b)
        record=a.seal_record(send,b'pending')
        restored=self.reopen(self.a.path,self.key_a).resume_session(sid,'initiator')
        self.resources.append(restored)
        resumed=restored.resume_handle('records','send',b'test-channel')
        self.assertEqual(restored.pending_record(resumed),(0,record))
        self.assertEqual(restored.seal_record(resumed,b'pending'),record)
        with self.assertRaises(PendingDeliveryError): restored.seal_record(resumed,b'different')

    def test_09_inbox_restart_and_replay_rejection(self):
        a,b,sid=self.pair()
        send,receive=self.handles(a,b)
        record=a.seal_record(send,b'accepted')
        self.assertEqual(b.open_record(receive,record),b'accepted')
        restored=self.reopen(self.b.path,self.key_b).resume_session(sid,'responder')
        self.resources.append(restored)
        resumed=restored.resume_handle('records','receive',b'test-channel')
        self.assertEqual(restored.pending_plaintext(resumed),(0,b'accepted'))
        with self.assertRaises(InvalidCiphertext): restored.open_record(resumed,record)

    def test_10_process_crash_after_send_commit(self):
        a,b,sid=self.pair()
        send,receive=self.handles(a,b)
        self.crash(sid,'send')
        pending=a.pending_record(send)
        self.assertEqual(pending[0],0)
        self.assertEqual(b.open_record(receive,pending[1]),b'public crash fixture')

    def test_11_process_crash_after_receive_commit(self):
        a,b,sid=self.pair()
        send,receive=self.handles(a,b)
        record=a.seal_record(send,b'public receive crash')
        self.crash(sid,'receive','responder',record)
        self.assertEqual(b.pending_plaintext(receive),(0,b'public receive crash'))
        with self.assertRaises(InvalidCiphertext): b.open_record(receive,record)

    def test_12_process_crash_before_database_commit(self):
        a,b,sid=self.pair()
        self.crash(sid,'uncommitted')
        restored=self.reopen(self.a.path,self.key_a).resume_session(sid,'initiator')
        self.resources.append(restored)
        self.assertEqual(restored.epoch,0)

    def test_13_failed_send_commit_releases_no_new_record(self):
        a,b,sid=self.pair()
        send,receive=self.handles(a,b)
        with patch.object(self.a,'_put',side_effect=sqlite3.OperationalError('public injected write failure')):
            with self.assertRaises(sqlite3.OperationalError): a.seal_record(send,b'after failure')
        self.assertIsNone(a.pending_record(send))
        record=a.seal_record(send,b'after failure')
        self.assertEqual(b.open_record(receive,record),b'after failure')

    def test_14_failed_receive_commit_releases_no_plaintext(self):
        a,b,sid=self.pair()
        send,receive=self.handles(a,b)
        record=a.seal_record(send,b'committed input')
        with patch.object(self.b,'_put',side_effect=sqlite3.OperationalError('public injected write failure')):
            with self.assertRaises(sqlite3.OperationalError): b.open_record(receive,record)
        self.assertIsNone(b.pending_plaintext(receive))
        self.assertEqual(b.open_record(receive,record),b'committed input')

    def test_15_epoch_persistence_and_stale_handle_rejection(self):
        a,b,sid=self.pair()
        old_send,old_receive=self.handles(a,b)
        a.rotate(1); b.rotate(1)
        restored=self.reopen(self.a.path,self.key_a).resume_session(sid,'initiator')
        self.resources.append(restored)
        self.assertEqual(restored.epoch,1)
        with self.assertRaises(VaultError): a.seal_record(old_send,b'stale')
        with self.assertRaises(VaultError): restored.rotate(0)
        send=restored.create_handle('records','send',b'test-channel')
        receive=b.create_handle('records','receive',b'test-channel')
        self.assertEqual(b.open_record(receive,restored.seal_record(send,b'epoch one')),b'epoch one')

    def test_16_pending_delivery_blocks_planned_rotation(self):
        a,b,sid=self.pair()
        send,receive=self.handles(a,b)
        record=a.seal_record(send,b'drain first')
        self.a.credentials.stage_identity_rotation(self.alice,1)
        with self.assertRaises(PendingDeliveryError): a.rotate(1)
        with self.assertRaises(PendingDeliveryError): a.revoke(send)
        with self.assertRaises(PendingDeliveryError): self.a.credentials.activate_rotation(self.alice,1)
        b.open_record(receive,record)
        b.acknowledge_received(receive,0); a.acknowledge_sent(send,0)
        self.a.credentials.activate_rotation(self.alice,1)

    def test_17_concurrent_writers_share_one_pending_output(self):
        a,b,sid=self.pair()
        send,receive=self.handles(a,b)
        def writer(payload):
            vault=Vault.open(self.a.path,self.key_a)
            try:
                session=vault.resume_session(sid,'initiator')
                try: return session.seal_record(send,payload)
                except PendingDeliveryError: return None
            finally: vault.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(writer,(b'writer one',b'writer two')))
        self.assertEqual(sum(value is not None for value in results),1)
        self.assertEqual(a.pending_record(send)[0],0)

    def test_18_concurrent_readers_accept_one_record_once(self):
        a,b,sid=self.pair()
        send,receive=self.handles(a,b)
        record=a.seal_record(send,b'one durable acceptance')
        def reader(unused):
            vault=Vault.open(self.b.path,self.key_b)
            try:
                session=vault.resume_session(sid,'responder')
                try: return session.open_record(receive,record)
                except InvalidCiphertext: return None
            finally: vault.close()
        with ThreadPoolExecutor(max_workers=2) as pool: results=list(pool.map(reader,range(2)))
        self.assertEqual(results.count(b'one durable acceptance'),1)
        self.assertEqual(results.count(None),1)

    def test_19_revocation_and_retirement_survive_restart(self):
        a,b,sid=self.pair()
        send,receive=self.handles(a,b)
        a.revoke(send)
        with self.assertRaises(VaultError): a.resume_handle('records','send',b'test-channel')
        with self.assertRaises(VaultError): a.create_handle('records','send',b'test-channel')
        a.retire()
        with self.assertRaises(VaultError): self.reopen(self.a.path,self.key_a).resume_session(sid,'initiator')

    def test_20_storage_adapters_and_capabilities(self):
        a,b,sid=self.pair()
        send,receive=self.handles(a,b,'files')
        plain,encoded,restored=self.folder/'plain',self.folder/'encoded',self.folder/'restored'
        plain.write_bytes(b'public persisted file fixture')
        a.encrypt_file(send,plain,encoded); b.decrypt_file(receive,encoded,restored)
        self.assertEqual(plain.read_bytes(),restored.read_bytes())
        with self.assertRaises(PendingDeliveryError): a.rotate(1)
        with self.assertRaises(PendingDeliveryError): a.retire()
        self.a.credentials.stage_identity_rotation(self.alice,1)
        with self.assertRaises(PendingDeliveryError): self.a.credentials.activate_rotation(self.alice,1)
        with self.assertRaises(PermissionError): a.seal_record(send,b'wrong purpose')
        send,receive=self.handles(a,b,'sectors')
        volume=bytes(range(16)); data=bytes(512)
        record=a.seal_sector(send,volume,7,9,data)
        self.assertEqual(b.open_sector(receive,volume,7,9,record),data)

    def test_21_modified_entry_and_revision_rejected(self):
        a,b,sid=self.pair()
        with closing(sqlite3.connect(self.a.path)) as conn, conn:
            revision,blob=conn.execute('SELECT revision,envelope FROM entries WHERE name=?',(a._name,)).fetchone()
            damaged=bytearray(blob); damaged[-1]^=1
            conn.execute('UPDATE entries SET envelope=? WHERE name=?',(bytes(damaged),a._name))
        with self.assertRaises(VaultError): a.epoch
        with closing(sqlite3.connect(self.a.path)) as conn, conn:
            conn.execute('UPDATE entries SET envelope=?,revision=? WHERE name=?',(blob,revision+1,a._name))
        with self.assertRaises(VaultError): a.epoch

    def test_22_bounds_and_acknowledgment_validation(self):
        a,b,sid=self.pair()
        send,receive=self.handles(a,b)
        with self.assertRaises(ValueError): a.seal_record(send,bytes(65537))
        with self.assertRaises(VaultError): a.acknowledge_sent(send,0)
        with self.assertRaises(VaultError): b.acknowledge_received(receive,0)
        with self.assertRaises(ValueError): a.rotate(True)
        with a._state(True) as state: state['slots'][send.token.hex()]['sequence']=LIMIT64
        with self.assertRaises(VaultError): a.seal_record(send,b'exhausted')

    def test_23_missing_or_closed_vault_is_not_reset(self):
        path=self.folder/'missing.db'
        with self.assertRaises(VaultError): Vault.open(path,self.key_a)
        self.assertFalse(path.exists())
        foreign=self.folder/'unrelated.sqlite3'
        with closing(sqlite3.connect(foreign)) as conn, conn:
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('CREATE TABLE unrelated(value)')
        with self.assertRaises(VaultError): Vault.open(foreign,self.key_a)
        with closing(sqlite3.connect(foreign)) as conn:
            self.assertEqual(conn.execute('PRAGMA journal_mode').fetchone()[0],'wal')
        closed=self.reopen(self.a.path,self.key_a); closed.close()
        with self.assertRaises(VaultError): closed.list_sessions()

    def test_24_sync_policy_and_complete_cli_demo(self):
        conn=self.a._connect()
        try:
            self.assertEqual(conn.execute('PRAGMA synchronous').fetchone()[0],2)
            self.assertEqual(conn.execute('PRAGMA journal_mode').fetchone()[0],'delete')
        finally: conn.close()
        done=subprocess.run([sys.executable,'-B',str(ROOT/'run.py'),'durable-demo','--work-dir',str(self.folder/'cli')],
            capture_output=True,text=True,check=True,timeout=15)
        report=json.loads(done.stdout)
        self.assertTrue(all(value for value in report.values() if type(value) is bool))


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--work-dir',type=Path)
    parser.add_argument('--report',type=Path,default=ROOT/'tests/durable-validation.json')
    args=parser.parse_args()
    global WORK
    if args.work_dir: WORK=args.work_dir.resolve()
    start=time.perf_counter()
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(DurableTests))
    report={'profile':'COLDSTEEL-DURABLE-v1','tests_run':result.testsRun,'failures':len(result.failures),
        'errors':len(result.errors),'passed':result.wasSuccessful(),'elapsed_seconds':round(time.perf_counter()-start,3),
        'sqlite_version':sqlite3.sqlite_version,'checks':[name for name in dir(DurableTests) if name.startswith('test_')],
        'source_sha256':{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(ROOT.rglob('*.py')) if '__pycache__' not in p.parts},
        'limitations':'Functional persistence and managed-credential validation. No external monotonic rollback anchor, administrative network service, OS KEK storage, application-side-effect exactly-once guarantee, hardware protection, cryptanalytic margin or production approval.'}
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return 0 if result.wasSuccessful() else 1


if __name__=='__main__': raise SystemExit(main())
