# SPDX-License-Identifier: Apache-2.0
"""Public-fixture performance evidence helpers; no cryptanalytic operations."""
from contextlib import contextmanager
from datetime import datetime,timezone
import hashlib,json,os,statistics,tempfile,threading,time
from pathlib import Path
import sys

REFERENCE=Path(__file__).resolve().parents[1]
REPO=REFERENCE.parents[1]
sys.path.insert(0,str(REFERENCE))
from coldsteel_ufn import Backend,ParallelNative
from coldsteel_ufn.native import NativeCipher
from coldsteel_ufn.filesystem import io_path

KEY=bytes(range(32))
VOLUME=bytes(range(16))

def fixture(label,size):return hashlib.shake_256(b'COLDSTEEL-public-tuning-v04/'+label).digest(size)
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def file_sha(path):
    with Path(path).open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
def runtime_hashes():
    files=list((REFERENCE/'coldsteel_ufn').glob('*.py'))+[REFERENCE/'coldsteel_ufn/coldsteel.cl',
          REFERENCE/'native/coldsteel_native.c',REFERENCE/('native/bin/coldsteel_native.dll' if os.name=='nt' else 'native/bin/libcoldsteel_native.dylib' if sys.platform=='darwin' else 'native/bin/libcoldsteel_native.so')]
    return {p.relative_to(REFERENCE).as_posix():sha(p) for p in sorted(files)}
def verify_runtime(expected):
    if runtime_hashes()!=expected:raise RuntimeError('Runtime source/build identity changed; rerun tuning')
def metadata():
    with NativeCipher(KEY) as cipher:native=cipher.metadata
    return dict(python=sys.version,process_cpu_count=getattr(os,'process_cpu_count',os.cpu_count)(),
                cpu_count=os.cpu_count(),native=native,runtime_source_sha256=runtime_hashes())
def atomic_json(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_name(path.name+'.new')
    with temporary.open('x',encoding='utf-8',newline='\n') as stream:
        json.dump(value,stream,indent=2);stream.write('\n')
    os.replace(temporary,path)
def new_json(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x',encoding='utf-8',newline='\n') as out:json.dump(value,out,indent=2);out.write('\n')
@contextmanager
def work_area(base):
    base=io_path(base).resolve()
    if base.is_relative_to(io_path(REPO).resolve()):raise ValueError('Benchmark work must stay outside the source repository')
    base.mkdir(parents=True,exist_ok=True)
    temporary=tempfile.TemporaryDirectory(prefix='case-',dir=base)
    folder=Path(temporary.name).resolve()
    assert folder.is_relative_to(base) and folder!=base
    try:yield folder
    finally:
        assert folder.resolve().is_relative_to(base) and folder.resolve()!=base
        temporary.cleanup()
def measurement(function):
    start=time.perf_counter();cpu=time.process_time();result=function()
    return dict(wall_seconds=time.perf_counter()-start,process_cpu_seconds=time.process_time()-cpu),result
def measures(samples,size):
    walls=[sample['wall_seconds'] for sample in samples];median=statistics.median(walls)
    return dict(samples=samples,median_seconds=median,min_seconds=min(walls),max_seconds=max(walls),
                aggregate_MiB_per_second=len(samples)*size/sum(walls)/1048576,
                median_MiB_per_second=size/median/1048576,
                process_cpu_seconds_per_MiB=sum(s['process_cpu_seconds'] for s in samples)/(len(samples)*size/1048576))
def session(kind,config):
    return ParallelNative(workers=config['workers'],max_in_flight=config['max_in_flight']) if kind=='native-parallel' else Backend(kind)
def check_session(engine):
    stats=engine.stats
    assert not stats['cpu_fallback']
    if isinstance(engine,ParallelNative):
        assert stats['active_jobs']==0 and stats['peak_in_flight']<=engine.max_in_flight
    return stats
def choose(rows,kind,tolerance=0.05):
    groups={}
    for row in rows:
        if row['kind']==kind:
            config=(row['workers'],row['max_in_flight'])
            groups.setdefault(config,[]).append(row['encrypt']['wall_seconds']+row['decrypt']['wall_seconds'])
    if not groups:raise ValueError('No successful samples to select')
    scored=[dict(workers=w,max_in_flight=q,median_round_trip_seconds=statistics.median(values),sample_count=len(values))
            for (w,q),values in groups.items()]
    best=min(x['median_round_trip_seconds'] for x in scored)
    near=[x for x in scored if x['median_round_trip_seconds']<=best*(1+tolerance)]
    selected=min(near,key=lambda x:(x['workers'],x['max_in_flight'],x['median_round_trip_seconds']))
    return selected,sorted(scored,key=lambda x:x['median_round_trip_seconds'])

class Evidence:
    """Frequent progress output; checkpoint completed rows between measurements."""
    def __init__(self,path,initial):
        self.path=Path(path)
        if self.path.exists():raise FileExistsError(self.path)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        self.events=self.path.with_suffix('.events.jsonl').open('x',encoding='utf-8',newline='\n')
        self.lock=threading.Lock();self.stop=threading.Event();self.phase='starting';self.engine=None
        self.started=time.perf_counter();self.data=initial
        atomic_json(self.path,self.data)
        self.thread=threading.Thread(target=self._heartbeats,name='coldsteel-progress',daemon=True)
        self.thread.start()
    def emit(self,event_type,**fields):
        row=dict(at_utc=datetime.now(timezone.utc).isoformat(),event=event_type,**fields)
        with self.lock:
            self.events.write(json.dumps(row)+'\n');self.events.flush()
            print(json.dumps(row),flush=True)
    def set_phase(self,phase,engine=None):
        with self.lock:self.phase=phase;self.engine=engine
        self.emit('phase',phase=phase)
    def _heartbeats(self):
        while not self.stop.wait(15):
            with self.lock:phase=self.phase;engine=self.engine
            fields=dict(phase=phase,total_elapsed_seconds=round(time.perf_counter()-self.started,1))
            if engine is not None:fields['session_stats']=dict(engine.stats)
            self.emit('heartbeat',**fields)
    def checkpoint(self):atomic_json(self.path,self.data)
    def finish(self):
        self.stop.set();self.thread.join();self.data['elapsed_seconds']=time.perf_counter()-self.started
        self.checkpoint();self.events.close()
