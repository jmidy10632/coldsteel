# SPDX-License-Identifier: Apache-2.0
"""Internal real-process crash fixture; all keys/data are public test values."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import argparse,ctypes as c,json,os,queue,socket,sys,threading
from ctypes import wintypes as w
from pathlib import Path
from unittest.mock import patch
from performance_support import REFERENCE,REPO,fixture,file_sha
from sustain_gpu_parallel import session,check_session
from coldsteel_ufn import InvalidCiphertext,storage
from coldsteel_ufn.journal import RecoveryStore
from coldsteel_ufn import journal_windows as win
sys.path.insert(0,str(REPO/'obfuscation/python'))
from coldsteel_privacy.files import seal_file,open_file
from coldsteel_privacy.network import TLSCredentials,send_file,receive_connected
from coldsteel_privacy.obfs4 import HelperBinary,send_obfs4_file,receive_obfs4_one

ROOTS=tuple(fixture(b'journal-crash-public-root-'+bytes([i]),32) for i in range(2))
OUTER=fixture(b'journal-crash-public-outer',32)
HELPER_SHA='1756c32cf79c98c93d563131e0885ce85e1a17144ef49c05d65845f1e481fbdf'
win.k.GetProcessTimes.argtypes=[w.HANDLE,c.POINTER(w.FILETIME),c.POINTER(w.FILETIME),c.POINTER(w.FILETIME),c.POINTER(w.FILETIME)]
win.k.GetProcessTimes.restype=w.BOOL

def process_birth(handle):
    times=[w.FILETIME() for _ in range(4)]
    win.check(win.k.GetProcessTimes(handle,*(c.byref(x) for x in times)))
    return [times[0].dwHighDateTime,times[0].dwLowDateTime]

def credentials(folder):
    p=folder/'identities'
    return (TLSCredentials(p/'client.pem',p/'client.key',p/'server.pem'),TLSCredentials(p/'server.pem',p/'server.key',p/'client.pem'))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for field in ('folder','profiles','helper','ready','report'):parser.add_argument('--'+field,type=Path,required=True)
    parser.add_argument('--backend',choices=('native-parallel','gpu-parallel'),required=True)
    parser.add_argument('--point',choices=('none','inner-write','outer-write','tls-receive','obfs4-receive','plaintext-write','pre-publish','post-publish'),required=True)
    parser.add_argument('--slot',type=int,choices=(0,1),required=True);parser.add_argument('--transfer-id',required=True)
    args=parser.parse_args();folder=win.io_path(args.folder);out=folder/'out';profile=json.loads(args.profiles.read_text(encoding='utf-8'))
    key=ROOTS[args.slot];binding=b'journal-parent-crash-v1';peers=credentials(folder);helpers=[]
    with RecoveryStore(folder/'state',[out]) as store,store.attempt(args.transfer_id) as attempt:
        paths={name:out/(name+'-'+attempt.id) for name in ('inner','opaque','received','unwrapped')};paths['restored']=out/'restored'
        def signal():
            row=dict(pid=os.getpid(),attempt=attempt.id,point=args.point,helpers=[dict(pid=p.pid,birth=process_birth(int(p._handle))) for p in helpers if p.poll() is None])
            temporary=args.ready.with_suffix('.new')
            with temporary.open('x',encoding='utf-8') as f:json.dump(row,f);f.flush();os.fsync(f.fileno())
            os.replace(temporary,args.ready)
            threading.Event().wait(120)
            raise TimeoutError('Controller did not terminate the paused fixture')
        original=attempt.staged_output
        @contextmanager
        def staged(destination,overwrite=False):
            with original(destination,overwrite) as writer:
                focus={'inner-write':'inner','outer-write':'opaque','tls-receive':'received','obfs4-receive':'received','plaintext-write':'restored'}.get(args.point)
                class Writer:
                    calls=0
                    def write(self,data):
                        value=writer.write(data);self.calls+=1
                        if focus and win.canonical(destination)==win.canonical(paths[focus]) and self.calls==(17 if focus in ('opaque','received') else 3):
                            writer.flush();signal()
                        return value
                    def __getattr__(self,name):return getattr(writer,name)
                yield Writer()
        rename=win.rename_handle
        def rename_checkpoint(handle,destination,overwrite):
            final=win.canonical(destination)==win.canonical(paths['restored'])
            if final and args.point=='pre-publish':signal()
            rename(handle,destination,overwrite)
            if final and args.point=='post-publish':signal()
        track=attempt.track_helper
        def track_helper(process):track(process);helpers.append(process)
        consumer='gpu-parallel' if args.backend=='native-parallel' else 'native-parallel'
        with patch.object(attempt,'staged_output',staged),patch.object(attempt,'track_helper',track_helper),patch.object(win,'rename_handle',rename_checkpoint),session(args.backend,'file',profile) as producer,session(consumer,'file',profile) as receiver:
            storage.encrypt_file(folder/'source',paths['inner'],key,chunk_size=65536,backend=producer,journal=attempt)
            seal_file(paths['inner'],paths['opaque'],OUTER,binding,journal=attempt)
            if args.point=='tls-receive':
                with socket.socket() as listener,ThreadPoolExecutor(max_workers=1) as pool:
                    listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(15)
                    def receiving():
                        connected,_=listener.accept()
                        with connected:return receive_connected(connected,paths['received'],peers[1],context=binding,timeout_seconds=30,journal=attempt)
                    pending=pool.submit(receiving)
                    send_file(*listener.getsockname(),paths['opaque'],peers[0],context=binding,interval_seconds=0,timeout_seconds=30)
                    pending.result(timeout=35)
            else:
                # Exercise journal-owned helpers on the normal restart path too.
                ready=queue.Queue();binary=HelperBinary(args.helper.resolve(),HELPER_SHA)
                client_state=attempt.helper_state('client');server_state=attempt.helper_state('server')
                with ThreadPoolExecutor(max_workers=1) as pool:
                    pending=pool.submit(receive_obfs4_one,paths['received'],peers[1],binary,server_state,ready=ready.put,
                        context=binding,timeout_seconds=30,journal=attempt)
                    try:bridge=ready.get(timeout=12)
                    except queue.Empty:
                        pending.result(timeout=5)
                        raise
                    send_obfs4_file(paths['opaque'],peers[0],binary,client_state,bridge,context=binding,
                        interval_seconds=0,timeout_seconds=30,journal=attempt)
                    pending.result(timeout=35)
            open_file(paths['received'],paths['unwrapped'],OUTER,binding,journal=attempt)
            wrong=out/('wrong-key-'+attempt.id);wrong.write_bytes(b'preserve wrong-key destination')
            try:storage.decrypt_file(paths['unwrapped'],wrong,ROOTS[1-args.slot],overwrite=True,backend=receiver,journal=attempt)
            except InvalidCiphertext:pass
            else:raise AssertionError('Wrong root accepted after restart')
            assert wrong.read_bytes()==b'preserve wrong-key destination'
            storage.decrypt_file(paths['unwrapped'],paths['restored'],key,overwrite=True,backend=receiver,journal=attempt)
            assert file_sha(paths['restored'])==file_sha(folder/'source')
            stats=dict(producer=check_session(producer),consumer=check_session(receiver))
        attempt_id=attempt.id
    args.report.write_text(json.dumps(dict(passed=True,pid=os.getpid(),attempt=attempt_id,producer=args.backend,consumer=consumer,
        key_slot=args.slot,wrong_key_rejected=True,plaintext_sha256=file_sha(out/'restored'),stats=stats,
        journal_complete=True,helpers_closed=all(p.poll() is not None for p in helpers)),indent=2)+'\n',encoding='utf-8')

if __name__=='__main__':main()
