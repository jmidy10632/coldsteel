# SPDX-License-Identifier: Apache-2.0
"""Thread-aware public-fixture profiling of authenticated gpu-parallel sectors."""
from contextlib import contextmanager,ExitStack
from datetime import datetime,timezone
from pathlib import Path
from time import perf_counter
from unittest.mock import patch
import argparse,json,threading
from performance_support import KEY,VOLUME,REFERENCE,Evidence,fixture,sha,metadata,measurement,work_area
from coldsteel_ufn import ParallelGPU,ParallelNative
from coldsteel_ufn.backends import Backend
from coldsteel_ufn.opencl import OpenCLGPU
from coldsteel_ufn.modes import _SIVCore
from coldsteel_ufn.native import NativeCipher
from coldsteel_ufn.storage import seal_sectors,open_sectors

@contextmanager
def tracing():
    rows={};lock=threading.Lock();events={}
    def add(label,seconds,byte_count=None):
        with lock:
            row=rows.setdefault(label,dict(calls=0,seconds=0.0));row['calls']+=1;row['seconds']+=seconds
            if byte_count is not None:row['bytes']=row.get('bytes',0)+byte_count
    def wrapper(owner,name,label):
        original=getattr(owner,name)
        def call(*args,**kwargs):
            start=perf_counter()
            try:
                value=original(*args,**kwargs)
                if name=='_enqueue':events[value.value]=args[1]
                if name=='_event_seconds':add('device/'+events.pop(args[1].value),value)
                if name=='_launch' and not hasattr(owner,'_enqueue'):add('device/'+args[1],value)
                return value
            finally:
                key=label+'/'+args[1] if name in ('_launch','_enqueue') else label
                size=len(args[2]) if name=='_write' else args[2] if name=='_read' else None
                add(key,perf_counter()-start,size)
        return patch.object(owner,name,call)
    with ExitStack() as stack:
        for owner,name,label in ((OpenCLGPU,'_write','owner/buffer_write'),(OpenCLGPU,'_read','owner/buffer_read'),
          (OpenCLGPU,'_launch','owner/dispatch_wait'),(OpenCLGPU,'_enqueue','owner/enqueue'),
          (OpenCLGPU,'_event_seconds','owner/profile_event'),(OpenCLGPU,'set_key','owner/key_setup'),
          (OpenCLGPU,'encrypt_independent','owner/multi_key_api'),(Backend,'gpu_blocks','owner/single_api'),
          (Backend,'gpu_blocks_many','owner/multi_api'),(ParallelGPU,'_pump','owner/pump'),
          (ParallelGPU,'_request','workers/request_wait'),(_SIVCore,'_tag','workers/authentication'),
          (NativeCipher,'__init__','workers/native_context_setup')):
            if hasattr(owner,name):stack.enter_context(wrapper(owner,name,label))
        yield rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',type=Path,required=True);parser.add_argument('--work-dir',type=Path,required=True)
    parser.add_argument('--phase',choices=('baseline','optimized'),required=True)
    parser.add_argument('--workers',type=int,default=8);parser.add_argument('--max-in-flight',type=int,default=32)
    parser.add_argument('--sectors',type=int,choices=(64,128,256,512),default=256)
    parser.add_argument('--samples',type=int,choices=range(1,6),default=3);args=parser.parse_args()
    record=dict(passed=False,recorded_at_utc=datetime.now(timezone.utc).isoformat(),phase=args.phase,**metadata(),rows=[],
      method=dict(samples=args.samples,sectors=args.sectors,sector_sizes=[512,4096],workers=args.workers,max_in_flight=args.max_in_flight,
      inclusive_nested_host_times=True,worker_times_sum_overlapping_threads=True,device_times_are_execution_only=True,
      tracing_overhead_included=True,power_occupancy_thermal_bandwidth_measured=False,public_fixtures_only=True,cryptanalysis_performed=False))
    evidence=Evidence(args.report,record)
    try:
        with work_area(args.work_dir):
            for size in (512,4096):
                requests=[(100+i*7,11+i,fixture(f'gpu-sector-profile-{size}-{i}'.encode(),size)) for i in range(args.sectors)]
                with ParallelNative(workers=16,max_in_flight=32) as cpu:expected=seal_sectors(KEY,VOLUME,requests,backend=cpu)
                opens=[(r[0],r[1],blob) for r,blob in zip(requests,expected,strict=True)]
                with ParallelGPU(workers=args.workers,max_in_flight=args.max_in_flight) as engine:
                    seal_sectors(KEY,VOLUME,[(i,0,bytes(512)) for i in range(args.workers)],backend=engine)
                    for repetition in range(args.samples):
                        evidence.set_phase(f'{args.phase}: {size}-byte sectors, sample {repetition+1}',engine)
                        with tracing() as trace:
                            enc,records=measurement(lambda:seal_sectors(KEY,VOLUME,requests,backend=engine))
                            dec,plain=measurement(lambda:open_sectors(KEY,VOLUME,opens,backend=engine))
                        assert records==expected and plain==[r[2] for r in requests]
                        record['rows'].append(dict(size=size,repetition=repetition+1,seal=enc,open=dec,traces=trace,stats=engine.stats,passed=True));evidence.checkpoint()
                    gpu=engine.metadata
                assert engine.closed and not engine.metadata.get('gpu_cleanup_errors',[])
                record.setdefault('sessions',[]).append(dict(size=size,metadata=gpu,cleanup=engine.metadata,stats=engine.stats))
        record.update(passed=True,benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (Path(__file__),Path(__file__).with_name('performance_support.py'))})
        evidence.emit('sector_profile_complete',phase=args.phase)
    except BaseException as error:record['error']=dict(type=type(error).__name__,detail=str(error));raise
    finally:evidence.finish()
if __name__=='__main__':main()
