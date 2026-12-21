# SPDX-License-Identifier: Apache-2.0
"""Complete authenticated file/sector comparison: native, parallel and GPU."""
import argparse,hashlib,json,os,platform,statistics,sys,tempfile,time
from pathlib import Path
from datetime import datetime,timezone

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from coldsteel_ufn import Backend,ParallelNative
from coldsteel_ufn.native import NativeCipher
from coldsteel_ufn.storage import encrypt_file,decrypt_file,seal_sectors,open_sectors

def fixture(label,n):return hashlib.shake_256(b'COLDSTEEL-public-parallel-benchmark/'+label).digest(n)
def timed(function):
    start=time.perf_counter();result=function();return time.perf_counter()-start,result
def summary(samples,size):
    median=statistics.median(samples)
    return dict(samples_seconds=samples,median_seconds=median,min_seconds=min(samples),max_seconds=max(samples),
                MiB_per_second=size/median/1048576)
def session(name,workers,window):
    return ParallelNative(workers=workers,max_in_flight=window) if name=='native-parallel' else Backend(name)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',type=Path,required=True);parser.add_argument('--workers',type=int,default=8)
    parser.add_argument('--max-in-flight',type=int);parser.add_argument('--samples',type=int,choices=range(1,8),default=3)
    args=parser.parse_args()
    if args.report.exists():raise FileExistsError(args.report)
    with ParallelNative(workers=args.workers,max_in_flight=args.max_in_flight) as check:window=check.max_in_flight
    key=bytes(range(32));volume=bytes(range(16));work=Path.cwd()/'work/coldsteel-parallel-v0.3';work.mkdir(parents=True,exist_ok=True)
    with NativeCipher(key) as cipher:native_metadata=cipher.metadata
    report=dict(recorded_at_utc=datetime.now(timezone.utc).isoformat(),passed=False,python=sys.version,
        platform=platform.platform(),native=native_metadata,files=[],sectors=[],fresh_sessions=[],
        method=dict(samples=args.samples,warmups_per_case=1,backends=['native','native-parallel','gpu'],
                    workers=args.workers,max_in_flight=window,
                    scope='Complete authenticated API calls; no raw-cipher or kernel-only substitutions',
                    warm_calls_include='Key derivation, native state creation/close, CMAC/S2V, CTR, tags; file calls also staging/fsync/publication',
                    warm_calls_exclude='Reusable session/compiler startup, input fixture generation and result comparison',
                    order='Backend iteration order alternates across cases; encryption then decryption in each sample',
                    fresh_session_scope='New session in this already-running process; OS/driver/library caches may be warm',
                    atomic_sector_claim='Whole-list API return only; no disk transaction or trusted freshness implementation',
                    public_fixtures_only=True,cryptanalysis_performed=False))
    try:
        with tempfile.TemporaryDirectory(prefix='benchmark-',dir=work) as temporary:
            folder=Path(temporary).resolve();assert folder.is_relative_to(work.resolve())
            for case,(size,chunk) in enumerate(((4096,4096),(65536,4096),(1048576,65536))):
                data=fixture(f'file-{size}'.encode(),size);source=folder/f'plain-{size}';source.write_bytes(data)
                names=['native','native-parallel','gpu']
                if case%2:names.reverse()
                for name in names:
                    with session(name,args.workers,window) as backend:
                        encoded=folder/f'{name}-{size}.cs';restored=folder/f'{name}-{size}.bin'
                        encrypt_file(source,encoded,key,chunk_size=chunk,backend=backend)
                        decrypt_file(encoded,restored,key,backend=backend);assert restored.read_bytes()==data
                        enc=[];dec=[]
                        for _ in range(args.samples):
                            seconds,_=timed(lambda:encrypt_file(source,encoded,key,chunk_size=chunk,overwrite=True,backend=backend));enc.append(seconds)
                            seconds,_=timed(lambda:decrypt_file(encoded,restored,key,overwrite=True,backend=backend));dec.append(seconds)
                            assert restored.read_bytes()==data
                        row=dict(backend=name,bytes=size,chunk_size=chunk,records=(size+chunk-1)//chunk,
                                 encrypt=summary(enc,size),decrypt=summary(dec,size),session_stats=backend.stats)
                        report['files'].append(row)
                        if name=='gpu':report['gpu']=dict(backend.metadata)
                        print('FILE',name,size,'chunk',chunk,'MiB/s',round(row['encrypt']['MiB_per_second'],3),flush=True)
                # One fresh-session complete encryption observation per path.
                if size==1048576:
                    for name in names:
                        dest=folder/f'fresh-{name}.cs'
                        def fresh():
                            with session(name,args.workers,window) as backend:
                                encrypt_file(source,dest,key,chunk_size=chunk,backend=backend)
                        seconds,_=timed(fresh)
                        with Backend('native') as verifier:
                            restored=folder/f'fresh-{name}.bin';decrypt_file(dest,restored,key,backend=verifier)
                        assert restored.read_bytes()==data
                        report['fresh_sessions'].append(dict(backend=name,bytes=size,chunk_size=chunk,encrypt_seconds=seconds))
            for case,(count,size) in enumerate(((1,512),(64,512),(64,4096))):
                requests=[(1000+i*3,50+i,fixture(f'sector-{count}-{size}-{i}'.encode(),size)) for i in range(count)]
                expected=seal_sectors(key,volume,requests,backend='native')
                opened=[(row[0],row[1],record) for row,record in zip(requests,expected,strict=True)]
                plain=[row[2] for row in requests];names=['native','native-parallel','gpu']
                if case%2:names.reverse()
                for name in names:
                    with session(name,args.workers,window) as backend:
                        assert seal_sectors(key,volume,requests,backend=backend)==expected
                        assert open_sectors(key,volume,opened,backend=backend)==plain
                        enc=[];dec=[]
                        for _ in range(args.samples):
                            seconds,result=timed(lambda:seal_sectors(key,volume,requests,backend=backend));assert result==expected;enc.append(seconds)
                            seconds,result=timed(lambda:open_sectors(key,volume,opened,backend=backend));assert result==plain;dec.append(seconds)
                        row=dict(backend=name,sectors=count,sector_bytes=size,bytes=count*size,
                                 seal=summary(enc,count*size),open=summary(dec,count*size),session_stats=backend.stats)
                        report['sectors'].append(row)
                        print('SECTORS',name,count,size,'MiB/s',round(row['seal']['MiB_per_second'],3),flush=True)
        report['passed']=True
    except BaseException as error:
        report['error']=dict(type=type(error).__name__,detail=str(error));raise
    finally:
        files=list((ROOT/'coldsteel_ufn').glob('*.py'))+[ROOT/'coldsteel_ufn/coldsteel.cl',Path(__file__),
              ROOT/'native/coldsteel_native.c',ROOT/'native/bin/coldsteel_native.dll']
        report['source_sha256']={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)}
        args.report.parent.mkdir(parents=True,exist_ok=True)
        with args.report.open('x',encoding='utf-8',newline='\n') as f:json.dump(report,f,indent=2);f.write('\n')
    print('Benchmark complete:',args.report,flush=True)
if __name__=='__main__':main()
