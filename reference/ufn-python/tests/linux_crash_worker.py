# SPDX-License-Identifier: Apache-2.0
"""Internal Linux real-parent crash fixture; public synthetic inputs only."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
import argparse,json,os,queue,socket,sys,threading
REFERENCE=Path(__file__).resolve().parents[1];REPO=REFERENCE.parents[1]
sys.path[:0]=[str(REFERENCE),str(REPO/'obfuscation/python')]
from coldsteel_ufn import ParallelNative,InvalidCiphertext,storage
from coldsteel_ufn.journal import RecoveryStore
from coldsteel_ufn import linux_fs as fs
from coldsteel_privacy.files import seal_file,open_file
from coldsteel_privacy.network import TLSCredentials,send_file,receive_connected
from coldsteel_privacy.obfs4 import HelperBinary,send_obfs4_file,receive_obfs4_one

KEYS=(bytes(range(32)),bytes(reversed(range(32))));OUTER=bytes([0xa5])*32
POINTS=('inner-write','outer-write','tls-receive','obfs4-receive','plaintext-write','pre-publish','post-publish')
def process_birth(pid):
    text=Path('/proc/'+str(pid)+'/stat').read_text();return int(text[text.rfind(')')+2:].split()[19])
def credentials(folder):
    p=folder/'identities'
    return (TLSCredentials(p/'client.pem',p/'client.key',p/'server.pem'),TLSCredentials(p/'server.pem',p/'server.key',p/'client.pem'))
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for value in ('folder','helper','ready','report'):parser.add_argument('--'+value,type=Path,required=True)
    parser.add_argument('--helper-sha256',required=True);parser.add_argument('--workers',type=int,choices=(1,2),required=True)
    parser.add_argument('--point',choices=('none',*POINTS),required=True);parser.add_argument('--slot',type=int,choices=(0,1),required=True);parser.add_argument('--transfer-id',required=True)
    args=parser.parse_args();os.umask(0o077);folder=args.folder;out=folder/'out';key=KEYS[args.slot];peers=credentials(folder);binding=b'linux-parent-crash-v1';helpers=[]
    with RecoveryStore(folder/'state',[out]) as store,store.attempt(args.transfer_id) as attempt:
        paths={name:out/(name+'-'+attempt.id) for name in ('inner','opaque','received','unwrapped')};paths['restored']=out/'restored'
        def signal():
            data=dict(pid=os.getpid(),point=args.point,attempt=attempt.id,helpers=[dict(pid=p.pid,birth=process_birth(p.pid)) for p in helpers if p.poll() is None])
            temporary=args.ready.with_suffix('.new')
            with temporary.open('x',encoding='utf-8') as stream:json.dump(data,stream);stream.flush();os.fsync(stream.fileno())
            os.replace(temporary,args.ready);threading.Event().wait(120);raise TimeoutError('Parent was not terminated by controller')
        original=attempt.staged_output
        @contextmanager
        def staged(destination,overwrite=False):
            with original(destination,overwrite) as writer:
                focus={'inner-write':'inner','outer-write':'opaque','tls-receive':'received','obfs4-receive':'received','plaintext-write':'restored'}.get(args.point)
                class Writer:
                    calls=0
                    def write(self,data):
                        value=writer.write(data);self.calls+=1
                        if focus and Path(destination)==paths[focus] and self.calls==(17 if focus in ('opaque','received') else 3):writer.flush();signal()
                        return value
                    def __getattr__(self,name):return getattr(writer,name)
                yield Writer()
        rename=fs.rename
        def rename_checkpoint(source_fd,source,destination_fd,destination,overwrite=False):
            final=destination=='restored'
            if final and args.point=='pre-publish':signal()
            rename(source_fd,source,destination_fd,destination,overwrite)
            if final and args.point=='post-publish':signal()
        track=attempt.track_helper
        def track_helper(process):track(process);helpers.append(process)
        with patch.object(attempt,'staged_output',staged),patch.object(attempt,'track_helper',track_helper),patch.object(fs,'rename',rename_checkpoint),ParallelNative(workers=args.workers,max_in_flight=2*args.workers) as producer,ParallelNative(workers=3-args.workers,max_in_flight=2*(3-args.workers)) as consumer:
            storage.encrypt_file(folder/'source',paths['inner'],key,chunk_size=65536,backend=producer,journal=attempt)
            seal_file(paths['inner'],paths['opaque'],OUTER,binding,journal=attempt)
            if args.point=='tls-receive':
                with socket.socket() as listener,ThreadPoolExecutor(max_workers=1) as pool:
                    listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(15)
                    def receiving():
                        connected,_=listener.accept()
                        with connected:return receive_connected(connected,paths['received'],peers[1],context=binding,timeout_seconds=30,journal=attempt)
                    future=pool.submit(receiving)
                    send_file(*listener.getsockname(),paths['opaque'],peers[0],context=binding,interval_seconds=0,timeout_seconds=30);future.result(timeout=35)
            else:
                ready=queue.Queue();binary=HelperBinary(args.helper,args.helper_sha256)
                client_state=attempt.helper_state('client');server_state=attempt.helper_state('server')
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future=pool.submit(receive_obfs4_one,paths['received'],peers[1],binary,server_state,ready=ready.put,context=binding,timeout_seconds=30,journal=attempt)
                    try:bridge=ready.get(timeout=12)
                    except queue.Empty:future.result(timeout=5);raise
                    send_obfs4_file(paths['opaque'],peers[0],binary,client_state,bridge,context=binding,interval_seconds=0,timeout_seconds=30,journal=attempt)
                    future.result(timeout=35)
            open_file(paths['received'],paths['unwrapped'],OUTER,binding,journal=attempt)
            wrong=out/('wrong-'+attempt.id);wrong.write_bytes(b'preserve')
            try:storage.decrypt_file(paths['unwrapped'],wrong,KEYS[1-args.slot],overwrite=True,backend=consumer,journal=attempt)
            except InvalidCiphertext:pass
            else:raise AssertionError('Wrong key accepted')
            assert wrong.read_bytes()==b'preserve'
            storage.decrypt_file(paths['unwrapped'],paths['restored'],key,overwrite=True,backend=consumer,journal=attempt)
            assert paths['restored'].read_bytes()==(folder/'source').read_bytes()
            stats=dict(producer=dict(producer.stats),consumer=dict(consumer.stats))
            for value in stats.values():assert value['active_jobs']==0 and not value['cpu_fallback']
        attempt_id=attempt.id
    args.report.write_text(json.dumps(dict(passed=True,attempt=attempt_id,wrong_key_rejected=True,helpers_closed=all(p.poll() is not None for p in helpers),stats=stats),indent=2)+'\n',encoding='utf-8')
if __name__=='__main__':main()
