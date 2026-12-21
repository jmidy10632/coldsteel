"""Fixture administration, real PQ establishment, restart and staged rotation."""
import os
from pathlib import Path
import tempfile

from coldsteel_ufn import InvalidCiphertext
from .durable import Vault, CredentialChanged
from .pqtls import establish_pair


def demo(work_dir):
    base = Path(work_dir).resolve()
    base.mkdir(parents=True, exist_ok=True)
    temporary = tempfile.TemporaryDirectory(prefix='durable-demo-', dir=base)
    folder = Path(temporary.name).resolve()
    assert folder.is_relative_to(base) and folder != base
    resources = []
    try:
        key_a, key_b = os.urandom(32), os.urandom(32)
        a, b = Vault.create(folder/'alice.db', key_a), Vault.create(folder/'bob.db', key_b)
        resources.extend((a, b))
        alice, bob = b'urn:coldsteel:peer:alice', b'urn:coldsteel:peer:bob'
        ap = a.credentials.enroll(alice, 'initiator')
        bp = b.credentials.enroll(bob, 'responder')
        # This fixture supplies authenticated administrative confirmation locally.
        a.credentials.provision_peer(bp, bp.fingerprint)
        b.credentials.provision_peer(ap, ap.fingerprint)
        first, second = a.endpoint(alice, bob), b.endpoint(bob, alice)
        resources.extend((first, second))
        sa, sb = establish_pair(first, second)
        resources.extend((sa.session, sb.session))
        send = sa.session.create_handle('records', 'send', b'durable-demo')
        receive = sb.session.create_handle('records', 'receive', b'durable-demo')
        record = sa.session.seal_record(send, b'persisted record')
        assert sb.session.open_record(receive, record) == b'persisted record'
        session_id = sa.binding.session_id
        sa.session.close(); sb.session.close(); a.close(); b.close()
        a, b = Vault.open(folder/'alice.db', key_a), Vault.open(folder/'bob.db', key_b)
        resources.extend((a, b))
        left, right = a.resume_session(session_id, 'initiator'), b.resume_session(session_id, 'responder')
        resources.extend((left, right))
        send = left.resume_handle('records', 'send', b'durable-demo')
        receive = right.resume_handle('records', 'receive', b'durable-demo')
        outbox_recovered = left.pending_record(send) == (0, record)
        inbox_recovered = right.pending_plaintext(receive) == (0, b'persisted record')
        rejected = False
        try: right.open_record(receive, record)
        except InvalidCiphertext: rejected = True
        right.acknowledge_received(receive, 0)
        left.acknowledge_sent(send, 0)
        left.rotate(1); right.rotate(1)
        epoch_persisted = a.resume_session(session_id, 'initiator').epoch == 1
        replacement = a.credentials.stage_identity_rotation(alice, 1)
        b.credentials.stage_peer_rotation(replacement, replacement.fingerprint, 1, ap.fingerprint)
        a.credentials.activate_rotation(alice, 1)
        b.credentials.activate_rotation(alice, 1, kind='peer')
        old_session_rejected = False
        try: left.create_handle('records', 'send', b'after-rotation')
        except CredentialChanged: old_session_rejected = True
        first, second = a.endpoint(alice, bob), b.endpoint(bob, alice)
        resources.extend((first, second))
        newer_a, newer_b = establish_pair(first, second)
        resources.extend((newer_a.session, newer_b.session))
        send = newer_a.session.create_handle('records', 'send', b'after-rotation')
        receive = newer_b.session.create_handle('records', 'receive', b'after-rotation')
        encoded = newer_a.session.seal_record(send, b'new credential generation')
        rotation_ok = newer_b.session.open_record(receive, encoded) == b'new credential generation'
        return {'profile': 'COLDSTEEL-DURABLE-v1', 'provisioned_pq_establishment': True,
            'outbox_recovered': outbox_recovered, 'inbox_recovered': inbox_recovered,
            'replay_rejected_after_restart': rejected, 'epoch_persisted': epoch_persisted,
            'old_managed_session_rejected_after_rotation': old_session_rejected,
            'rotated_credentials_establish_new_session': rotation_ok,
            'administration': 'in-process trusted fixture; real bootstrap requires an authentic administrative channel',
            'full_database_rollback_detection': 'requires an external trusted anchor'}
    finally:
        for item in reversed(resources): item.close()
        temporary.cleanup()
