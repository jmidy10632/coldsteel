# SPDX-License-Identifier: Apache-2.0
"""Owned-loopback fault fixtures; production transport code is not modified."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import queue, socket, threading
from unittest.mock import patch

from performance_support import REPO
import sys
sys.path.insert(0, str(REPO/'obfuscation/python'))
from coldsteel_privacy import network, obfs4
from coldsteel_privacy.common import PrivacyError


class InjectedInterruption(OSError):
    pass


@contextmanager
def managed_helpers():
    """Observe only helpers started by this synchronous test operation."""
    instances=[]
    original=obfs4.ManagedObfs4.start
    def start(instance):
        result=original(instance)
        instances.append(instance)
        return result
    with patch.object(obfs4.ManagedObfs4, 'start', start):
        yield instances
    for instance in instances:
        assert instance.process.poll() is not None, 'Helper process survived transfer cleanup'
        assert not any(t and t.is_alive() for t in (instance._reader,instance._stderr)), 'Helper reader survived cleanup'
        assert not (instance.state/'parent.lock').exists(), 'Helper state lock survived cleanup'


@contextmanager
def interruption(mode, helpers):
    state=dict(mode=mode,triggered=mode=='collision',cells_sent=0,receiver_deadline_observed=False)
    original_send=network.TLSStream.sendall
    original_shutdown=network.TLSStream.shutdown
    def send(stream,data):
        original_send(stream,data)
        state['cells_sent']+=1
        if state['cells_sent']!=17 or mode not in ('socket-drop','stall','kill-client','kill-server'):
            return
        state['triggered']=True
        if mode=='stall':
            # The receiver has its own shorter, real TLS deadline. Do not
            # alter clocks, replace receive calls or manufacture its error.
            threading.Event().wait(2.5)
        elif mode.startswith('kill-'):
            role=mode.removeprefix('kill-')
            selected=[item for item in helpers if item.role==role]
            assert len(selected)==1
            selected[0].process.terminate()
            selected[0].process.wait(timeout=3)
        else:
            stream.socket.shutdown(socket.SHUT_RDWR)
        raise InjectedInterruption('Controlled transfer interruption')
    def shutdown(stream):
        if mode=='missing-close' and not state['triggered']:
            state['triggered']=True
            raise InjectedInterruption('Controlled missing TLS completion')
        return original_shutdown(stream)
    with patch.object(network.TLSStream,'sendall',send),patch.object(network.TLSStream,'shutdown',shutdown):
        yield state


def transfer(source,destination,credentials,context,*,route,folder,helper,control=None,
             mode=None,other_credentials=None,timeout=30):
    """One real transfer, with independently bounded sender and receiver."""
    errors=[];sent=received=None;bridge_hash=None
    import hashlib
    with managed_helpers() as helpers, interruption(mode,helpers) as injection:
        with ThreadPoolExecutor(max_workers=1) as pool:
            receiver_timeout=1.5 if mode=='stall' else timeout
            sender_timeout=max(5,timeout)
            if route=='opaque-obfs4-tls':
                ready=queue.Queue()
                pending=pool.submit(obfs4.receive_obfs4_one,destination,credentials[1],control or helper,
                    folder/'server-state',ready=ready.put,context=context,timeout_seconds=receiver_timeout)
                bridge=ready.get(timeout=12)
                assert bridge.host=='127.0.0.1'
                bridge_hash=hashlib.sha256(bridge.cert.encode('ascii')).hexdigest()
                sending=lambda:obfs4.send_obfs4_file(source,(other_credentials or credentials)[0],helper,
                    folder/'client-state',bridge,context=context,interval_seconds=0,timeout_seconds=sender_timeout)
                listener=None
            else:
                listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(receiver_timeout)
                address=listener.getsockname()
                def receive():
                    connected,_=listener.accept()
                    with connected:
                        return network.receive_connected(connected,destination,credentials[1],context=context,timeout_seconds=receiver_timeout)
                pending=pool.submit(receive)
                sending=lambda:network.send_file(*address,source,(other_credentials or credentials)[0],
                    context=context,interval_seconds=0,timeout_seconds=sender_timeout)
            try:
                try:sent=sending()
                except (OSError,PrivacyError) as error:errors.append(dict(side='sender',type=type(error).__name__))
                try:received=pending.result(timeout=timeout+12)
                except (OSError,PrivacyError) as error:
                    if mode=='stall':
                        injection['receiver_deadline_observed']='deadline' in str(error).lower()
                    errors.append(dict(side='receiver',type=type(error).__name__))
            finally:
                if listener is not None:listener.close()
    if mode is None and other_credentials is None:
        assert not errors and sent is not None and received is not None, errors
    else:
        assert errors and received is None, 'Interrupted transfer published a result'
        if mode is not None:assert injection['triggered'], 'Fault was never triggered'
        if mode=='stall':assert injection['receiver_deadline_observed'], 'Receiver did not observe its actual deadline'
    return dict(sent=sent,received=received,errors=errors,injection=injection,
        helper_processes_started=len(helpers),helper_processes_closed=len(helpers),
        helper_threads_joined=True,state_locks_removed=True,server_identity_sha256=bridge_hash)


def assert_no_staging(folder):
    assert not list(folder.rglob('.privacy-*.tmp')), 'Privacy staging survived handled failure'
    assert not list(folder.rglob('.coldsteel-*.tmp')), 'Inner staging survived handled failure'
    assert not list(folder.rglob('parent.lock')), 'Managed helper lock survived handled failure'
