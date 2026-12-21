# SPDX-License-Identifier: Apache-2.0
"""Bounded raw-block and authenticated-storage implementation benchmarks."""
import argparse,concurrent.futures,hashlib,json,os,platform,statistics,sys,tempfile,threading,time
from pathlib import Path
from datetime import datetime,timezone

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from coldsteel_ufn import Backend,COLDSTEELUFN
from coldsteel_ufn.native import NativeCipher
from coldsteel_ufn.opencl import OpenCLGPU
from coldsteel_ufn.storage import encrypt_file,decrypt_file,seal_sector,open_sector

def fixture(label,n):return hashlib.shake_256(b'COLDSTEEL-public-performance/'+label).digest(n)
def measure(function,expected):
    start=time.perf_counter();actual=function();seconds=time.perf_counter()-start
    if expected is not None:assert actual==expected
    return seconds
def summary(samples,n):
    median=statistics.median(samples)
    return dict(samples_seconds=samples,median_seconds=median,min_seconds=min(samples),max_seconds=max(samples),
                MiB_per_second=n/median/1048576 if n else 0)
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args()
    if args.report.exists():raise FileExistsError(args.report)
    key=bytes(range(32));volume=bytes(range(16));native=NativeCipher(key);gpu=OpenCLGPU(key)
    workers=min(8,getattr(os,'process_cpu_count',os.cpu_count)() or 1)
    local=threading.local();resources=[];lock=threading.Lock()
    def worker(data):
        if not hasattr(local,'cipher'):
            local.cipher=NativeCipher(key)
            with lock:resources.append(local.cipher)
        return local.cipher.encrypt_blocks(data)
    pool=concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    barrier=threading.Barrier(workers)
    def warm_worker(_):
        value=worker(bytes(16))
        barrier.wait(timeout=30)
        return value
    def parallel(data):
        return b''.join(pool.map(worker,[data[i:i+2048] for i in range(0,len(data),2048)]))
    result=dict(recorded_at_utc=datetime.now(timezone.utc).isoformat(),passed=False,
                method=dict(raw_samples=7,storage_samples=3,warmups=1,
                  raw_order='Alternating native-single/native-parallel/GPU order on each repetition',
                  native_optimization='Clang -O3 native full-round loop and cached KMAC prefix; established library Keccak',
                  native_threads_single=1,native_parallel_max_workers=workers,native_parallel_chunk_blocks=128,
                  gpu_dispatch_blocks=128,raw_includes='Complete Python API calls including buffer creation/copy/dispatch/readback',
                  raw_excludes='Precreated contexts and operative-key/prefix setup',
                  storage_includes='SIV KDF/key setup, CMAC/S2V, CTR, tags; files also staged write, fsync and publication',
                  storage_excludes='Reusable backend context startup and fixture preparation',
                  simd_or_best_possible_cpu_claim=False,public_fixtures_only=True,cryptanalysis_performed=False),
                native=native.metadata,gpu=gpu.metadata,gpu_build_log=gpu.build_log,
                initial_native_key_setup_seconds=native.key_setup_seconds,
                initial_gpu_context_setup_seconds=gpu.context_setup_seconds,initial_gpu_key_setup=gpu.key_setup,
                python=sys.version,platform=platform.platform(),raw=[],sectors=[],files=[])
    try:
        startup=time.perf_counter()
        warm=list(pool.map(warm_worker,range(workers)))
        assert all(x==native.encrypt_block(bytes(16)) for x in warm)
        result['native_parallel_startup_seconds']=time.perf_counter()-startup
        result['method']['native_parallel_contexts_created']=len(resources)
        for n in (1,8,64,256,1024,4096,16384):
            data=fixture(f'raw-{n}'.encode(),n*16);expected=native.encrypt_blocks(data)
            functions={'native_single':lambda:native.encrypt_blocks(data),
                       'native_parallel':lambda:parallel(data),'gpu':lambda:gpu.encrypt_blocks(data)}
            samples={name:[] for name in functions};events=[]
            for f in functions.values():assert f()==expected
            for repeat in range(7):
                order=list(functions)
                if repeat%2:order.reverse()
                for name in order:
                    samples[name].append(measure(functions[name],expected))
                    if name=='gpu':events.append(gpu.timings['kernel_seconds'])
            row=dict(blocks=n,bytes=len(data),**{name:summary(values,len(data)) for name,values in samples.items()},
                     gpu_kernel_samples_seconds=events)
            row['native_single_to_gpu_ratio']=row['native_single']['median_seconds']/row['gpu']['median_seconds']
            row['native_parallel_to_gpu_ratio']=row['native_parallel']['median_seconds']/row['gpu']['median_seconds']
            result['raw'].append(row)
            print('RAW',n,'native/GPU',round(row['native_single_to_gpu_ratio'],3),
                  'parallel/GPU',round(row['native_parallel_to_gpu_ratio'],3),flush=True)
        work=Path.cwd()/'work/coldsteel-software-v0.2';work.mkdir(parents=True,exist_ok=True)
        with Backend('native') as nb,Backend('gpu') as gb,tempfile.TemporaryDirectory(prefix='benchmark-',dir=work) as tmp:
            folder=Path(tmp).resolve();assert folder.is_relative_to(work.resolve())
            for size in (512,4096):
                data=fixture(f'sector-{size}'.encode(),size)
                expected=seal_sector(key,volume,10,20,data,backend=nb)
                for name,backend in (('native',nb),('gpu',gb)):
                    assert seal_sector(key,volume,10,20,data,backend=backend)==expected
                    enc=[];dec=[]
                    for _ in range(3):
                        enc.append(measure(lambda:seal_sector(key,volume,10,20,data,backend=backend),expected))
                        dec.append(measure(lambda:open_sector(key,volume,10,20,expected,backend=backend),data))
                    result['sectors'].append(dict(backend=name,bytes=size,seal=summary(enc,size),open=summary(dec,size)))
            for size in (4096,65536,1048576):
                data=fixture(f'file-{size}'.encode(),size);source=folder/f'plain-{size}.bin';source.write_bytes(data)
                for name,backend in (('native',nb),('gpu',gb)):
                    encoded=folder/f'{name}-{size}.cs';restored=folder/f'{name}-{size}.bin'
                    chunk=4096 if size==4096 else 65536
                    encrypt_file(source,encoded,key,chunk_size=chunk,backend=backend)
                    decrypt_file(encoded,restored,key,backend=backend);assert restored.read_bytes()==data
                    enc=[];dec=[]
                    for _ in range(3):
                        enc.append(measure(lambda:encrypt_file(source,encoded,key,chunk_size=chunk,overwrite=True,backend=backend),None))
                        dec.append(measure(lambda:decrypt_file(encoded,restored,key,overwrite=True,backend=backend),None))
                        assert restored.read_bytes()==data
                    row=dict(backend=name,bytes=size,chunk_size=chunk,encrypt=summary(enc,size),decrypt=summary(dec,size))
                    result['files'].append(row)
                    print('FILE',name,size,'encryptMiB/s',round(row['encrypt']['MiB_per_second'],3),flush=True)
            result['storage_backend_stats']={'native':dict(nb.stats),'gpu':dict(gb.stats)}
            result['storage_gpu_metadata']=dict(gb.metadata)
        result['passed']=True
    except BaseException as error:
        result['error']=dict(type=type(error).__name__,detail=str(error));raise
    finally:
        pool.shutdown(wait=True)
        for c in resources:c.close()
        native.close();gpu.close()
        result['gpu_cleanup_errors']=gpu.cleanup_errors
        selected=list((ROOT/'coldsteel_ufn').glob('*.py'))+[ROOT/'coldsteel_ufn/coldsteel.cl',
                   ROOT/'native/coldsteel_native.c',ROOT/'native/bin/coldsteel_native.dll',Path(__file__)]
        result['source_sha256']={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(selected)}
        args.report.parent.mkdir(parents=True,exist_ok=True)
        with args.report.open('x',encoding='utf-8',newline='\n') as f:json.dump(result,f,indent=2);f.write('\n')
    print('Benchmark complete:',args.report,flush=True)
if __name__=='__main__':main()
