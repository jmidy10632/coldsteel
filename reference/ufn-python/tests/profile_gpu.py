# SPDX-License-Identifier: Apache-2.0
"""Public-fixture GPU dispatch and complete authenticated-operation profiling."""
from contextlib import contextmanager,ExitStack
from datetime import datetime,timezone
from pathlib import Path
from time import perf_counter
from unittest.mock import patch
import argparse,hashlib,json
from performance_support import (KEY,VOLUME,REFERENCE,Backend,ParallelNative,Evidence,fixture,
    file_sha,sha,work_area,metadata,measurement,measures)
from coldsteel_ufn.opencl import OpenCLGPU
from coldsteel_ufn.native import NativeCipher
from coldsteel_ufn.modes import _SIVCore
from coldsteel_ufn.storage import encrypt_file,decrypt_file,seal_sectors,open_sectors

@contextmanager
def tracing():
    """Inclusive nested wall times; no GPU buffers, keys or plaintext logged."""
    rows={}
    def wrap(owner,name,label):
        original=getattr(owner,name)
        def call(*args,**kwargs):
            start=perf_counter()
            try:
                result=original(*args,**kwargs)
                if name=='_launch':
                    key='device/'+args[1];row=rows.setdefault(key,dict(calls=0,seconds=0.0))
                    row['calls']+=1;row['seconds']+=result
                return result
            finally:
                key=(label+'/'+args[1]) if name=='_launch' else label
                row=rows.setdefault(key,dict(calls=0,seconds=0.0));row['calls']+=1;row['seconds']+=perf_counter()-start
                if name in ('_write','_read'):
                    size=len(args[2]) if name=='_write' else args[2]
                    row['bytes']=row.get('bytes',0)+size
        return patch.object(owner,name,call)
    with ExitStack() as stack:
        for owner,name,label in ((OpenCLGPU,'_write','buffer_write'),(OpenCLGPU,'_read','buffer_read'),
             (OpenCLGPU,'_launch','dispatch_wait'),(OpenCLGPU,'set_key','gpu_key_setup'),
             (Backend,'gpu_blocks','gpu_api'),(_SIVCore,'_tag','authentication'),(_SIVCore,'_ctr','ctr'),
             (NativeCipher,'__init__','native_mac_context_setup')):
            stack.enter_context(wrap(owner,name,label))
        yield rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',type=Path,required=True);parser.add_argument('--work-dir',type=Path,required=True)
    parser.add_argument('--phase',choices=('baseline','optimized'),required=True)
    parser.add_argument('--chunks',type=int,nargs='+',required=True);parser.add_argument('--samples',type=int,choices=range(1,6),default=3)
    args=parser.parse_args();info=metadata()
    report=dict(recorded_at_utc=datetime.now(timezone.utc).isoformat(),passed=False,phase=args.phase,**info,raw=[],authenticated=[],
        method=dict(raw_blocks=4096,samples=args.samples,chunk_candidates=args.chunks,file_bytes=1048576,file_chunk_bytes=65536,
        sectors=128,sector_bytes=4096,nested_wall_times_are_inclusive=True,device_events_are_execution_only=True,
        dispatch_wait_includes_enqueue_event_wait_and_profile_queries=True,host_trace_overhead_included=True,
        no_occupancy_bandwidth_or_power_counters=True,public_fixtures_only=True,cryptanalysis_performed=False))
    evidence=Evidence(args.report,report)
    try:
        data=fixture(b'gpu-raw-profile',4096*16)
        with NativeCipher(KEY) as native:expected=native.encrypt_blocks(data)
        for chunk in args.chunks:
            evidence.set_phase(f'{args.phase}: raw GPU batch {chunk}')
            with OpenCLGPU(KEY,chunk_blocks=chunk) as gpu:
                assert gpu.encrypt_blocks(data[:512])==expected[:512]
                enc=[];dec=[];traces=[]
                for repetition in range(args.samples):
                    with tracing() as trace:
                        timing,out=measurement(lambda:gpu.encrypt_blocks(data));assert out==expected;enc.append(timing)
                        timing,out=measurement(lambda:gpu.decrypt_blocks(expected));assert out==data;dec.append(timing)
                    traces.append(trace)
                row=dict(chunk_blocks=chunk,encrypt=measures(enc,len(data)),decrypt=measures(dec,len(data)),traces=traces,gpu=gpu.metadata)
            assert not gpu.cleanup_errors
            report['raw'].append(row);evidence.checkpoint()
        with work_area(args.work_dir) as folder:
            source=folder/'plain.bin';payload=fixture(b'gpu-auth-profile-file',1048576);source.write_bytes(payload)
            requests=[(i*3,7,fixture(f'gpu-auth-sector-{i}'.encode(),4096)) for i in range(128)]
            with ParallelNative(workers=16,max_in_flight=32) as native:
                expected_sectors=seal_sectors(KEY,VOLUME,requests,backend=native)
                expected_file=folder/'native.cs'
                with patch('coldsteel_ufn.storage.os.urandom',lambda n:bytes(range(n))):encrypt_file(source,expected_file,KEY,chunk_size=65536,backend=native)
            # Profile the actual default authenticated storage backend separately.
            with Backend('gpu') as gpu:
                seal_sectors(KEY,VOLUME,[(0,0,bytes(512))],backend=gpu)
                report['default_gpu_chunk_blocks']=gpu._gpu.chunk_blocks;report['gpu']=gpu.metadata
                for kind in ('file','sectors'):
                    for repetition in range(args.samples):
                        evidence.set_phase(f'{args.phase}: authenticated {kind}, sample {repetition+1}/{args.samples}',gpu)
                        with tracing() as trace:
                            if kind=='file':
                                encoded=folder/'gpu.cs';restored=folder/'restored.bin'
                                with patch('coldsteel_ufn.storage.os.urandom',lambda n:bytes(range(n))):
                                    enc,_=measurement(lambda:encrypt_file(source,encoded,KEY,chunk_size=65536,overwrite=True,backend=gpu))
                                dec,_=measurement(lambda:decrypt_file(expected_file,restored,KEY,overwrite=True,backend=gpu))
                                assert encoded.read_bytes()==expected_file.read_bytes() and restored.read_bytes()==payload
                            else:
                                enc,records=measurement(lambda:seal_sectors(KEY,VOLUME,requests,backend=gpu));assert records==expected_sectors
                                opens=[(r[0],r[1],blob) for r,blob in zip(requests,expected_sectors,strict=True)]
                                dec,recovered=measurement(lambda:open_sectors(KEY,VOLUME,opens,backend=gpu));assert recovered==[r[2] for r in requests]
                        report['authenticated'].append(dict(kind=kind,repetition=repetition+1,encrypt=enc,decrypt=dec,traces=trace,passed=True));evidence.checkpoint()
                report['backend_stats']=gpu.stats
            assert not gpu.metadata.get('gpu_cleanup_errors',[])
        report.update(passed=True,benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (Path(__file__),Path(__file__).with_name('performance_support.py'))})
        evidence.emit('profiling_complete',phase=args.phase)
    except BaseException as error:report['error']=dict(type=type(error).__name__,detail=str(error));raise
    finally:evidence.finish()
if __name__=='__main__':main()
