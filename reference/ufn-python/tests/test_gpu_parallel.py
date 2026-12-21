# SPDX-License-Identifier: Apache-2.0
"""Functional isolation, ordered publication and failure/drain tests for GPU workers."""
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
import argparse,json,subprocess,sys,threading,time,unittest
from performance_support import KEY,VOLUME,REFERENCE,fixture,sha,runtime_hashes,work_area
from coldsteel_ufn import Backend,ParallelGPU,InvalidCiphertext
from coldsteel_ufn import storage

class PipelineTests(unittest.TestCase):
    work=None;stats=[]
    def drained(self,engine):
        s=engine.stats
        self.assertEqual(s['active_jobs'],0);self.assertEqual(s['gpu_requests_pending'],0)
        self.assertEqual(s['gpu_requests_submitted'],s['gpu_requests_completed'])
        self.assertEqual(s['worker_sessions_created'],s['worker_sessions_closed'])
        self.assertLessEqual(s['peak_in_flight'],engine.max_in_flight)
        self.assertLessEqual(s['peak_gpu_requests_pending'],engine.workers)
        self.assertFalse(s['cpu_fallback']);self.assertTrue(engine._requests.empty())
    def test_01_file_formats_boundaries_and_reuse(self):
        with work_area(self.work) as folder,ParallelGPU(workers=4,max_in_flight=8) as engine:
            for size in (0,1,4095,4096,4097,65537):
                source=folder/f'p-{size}';plain=fixture(f'pipeline-{size}'.encode(),size);source.write_bytes(plain)
                a=folder/f'n-{size}';b=folder/f'g-{size}';out=folder/f'o-{size}'
                for dest,backend in ((a,'native'),(b,engine)):
                    with patch('coldsteel_ufn.storage.os.urandom',lambda n:bytes(range(n))):
                        storage.encrypt_file(source,dest,KEY,chunk_size=65536,backend=backend)
                self.assertEqual(a.read_bytes(),b.read_bytes())
                storage.decrypt_file(a,out,KEY,backend=engine);self.assertEqual(out.read_bytes(),plain)
                storage.decrypt_file(b,out,KEY,overwrite=True,backend='native');self.assertEqual(out.read_bytes(),plain)
                self.drained(engine)
            type(self).stats.append(engine.stats)
        self.assertTrue(engine.closed);self.assertFalse(engine.metadata.get('gpu_cleanup_errors',[]))
    def test_02_worker_key_isolation_and_gpu_owner_during_reordering(self):
        requests=[(i*3,9+i,fixture(f'isolation-{i}'.encode(),512 if i%2 else 4096)) for i in range(24)]
        expected=storage.seal_sectors(KEY,VOLUME,requests,backend='native')
        original=storage._sector_record;second=threading.Event();completion=[];sessions=[];gpu_threads=[];keys=[]
        def reorder(item,backend,**kwargs):
            if item[0]==0 and not second.wait(10):raise TimeoutError('Pipeline ordering test timed out')
            value=original(item,backend,**kwargs);completion.append(item[0])
            if item[0]==3:second.set()
            return value
        with ParallelGPU(workers=4,max_in_flight=8) as engine:
            factory=engine._job_backend;gpu_call=engine.coordinator.gpu_blocks;gpu_many=engine.coordinator.gpu_blocks_many
            def capture():
                value=factory();sessions.append(value);return value
            def owner(key,data):
                gpu_threads.append(threading.get_ident());keys.append(key);return gpu_call(key,data)
            def owner_many(rows):
                rows=list(rows);gpu_threads.extend([threading.get_ident()]*len(rows));keys.extend(key for key,_ in rows)
                return gpu_many(rows)
            with patch.object(engine,'_job_backend',capture),patch.object(engine.coordinator,'gpu_blocks',owner),patch.object(engine.coordinator,'gpu_blocks_many',owner_many),patch('coldsteel_ufn.storage._sector_record',reorder):
                actual=storage.seal_sectors(KEY,VOLUME,requests,backend=engine)
            self.assertEqual(actual,expected);self.assertNotEqual(completion[0],0)
            self.assertEqual(set(gpu_threads),{threading.get_ident()});self.assertEqual(len(set(keys)),len(requests))
            self.assertEqual(len({id(b) for b in sessions}),len(requests))
            self.assertTrue(all(b.closed and not b._resources and b._gpu is None and b._owner!=threading.get_ident() for b in sessions))
            self.assertGreater(engine.stats['worker_threads_used'],1);self.drained(engine)
            opens=[(r[0],r[1],v) for r,v in zip(requests,actual,strict=True)]
            self.assertEqual(storage.open_sectors(KEY,VOLUME,opens,backend=engine),[r[2] for r in requests]);self.drained(engine)
            type(self).stats.append(engine.stats)
    def test_03_authentication_and_format_failure_never_publish(self):
        with work_area(self.work) as folder,ParallelGPU(workers=4,max_in_flight=8) as engine:
            source=folder/'plain';source.write_bytes(fixture(b'pipeline-tamper',8193));encoded=folder/'good'
            storage.encrypt_file(source,encoded,KEY,backend='native');original=encoded.read_bytes();variants=[]
            for pos in (0,storage.HEADER.size,storage.HEADER.size+16,storage.HEADER.size+32,len(original)-1):
                bad=bytearray(original);bad[pos]^=1;variants.append(bytes(bad))
            variants.extend((original[:-1],original+b'x'))
            dest=folder/'destination';badpath=folder/'bad'
            for bad in variants:
                badpath.write_bytes(bad)
                for existing in (False,True):
                    if dest.exists():dest.unlink()
                    if existing:dest.write_bytes(b'preserve')
                    with self.assertRaises(InvalidCiphertext):storage.decrypt_file(badpath,dest,KEY,overwrite=existing,backend=engine)
                    if existing:self.assertEqual(dest.read_bytes(),b'preserve')
                    else:self.assertFalse(dest.exists())
                    self.assertFalse(list(folder.glob('.coldsteel-*.tmp')));self.drained(engine)
            storage.decrypt_file(encoded,dest,KEY,overwrite=True,backend=engine);self.assertEqual(dest.read_bytes(),source.read_bytes())
            requests=[(i,2,bytes([i])*512) for i in range(9)];records=storage.seal_sectors(KEY,VOLUME,requests,backend=engine)
            corrupted=records[-1][:-1]+bytes([records[-1][-1]^1]);sentinel=object();result=sentinel
            opens=[(r[0],r[1],blob) for r,blob in zip(requests,records,strict=True)];opens[-1]=(8,2,corrupted)
            with self.assertRaises(InvalidCiphertext):result=storage.open_sectors(KEY,VOLUME,opens,backend=engine)
            self.assertIs(result,sentinel);self.drained(engine)
    def test_04_gpu_failure_drains_workers_and_preserves_destination(self):
        with work_area(self.work) as folder:
            source=folder/'plain';source.write_bytes(fixture(b'gpu-pipeline-fault',131073));encoded=folder/'good'
            storage.encrypt_file(source,encoded,KEY,chunk_size=65536,backend='native')
            for decrypt in (False,True):
                dest=folder/f'dest-{decrypt}';dest.write_bytes(b'preserve')
                with ParallelGPU(workers=4,max_in_flight=8) as engine:
                    storage.seal_sectors(KEY,VOLUME,[(0,0,bytes(512))],backend=engine)
                    def fail(_):raise RuntimeError('Injected pipeline GPU failure')
                    with patch.object(engine.coordinator._gpu,'encrypt_blocks',fail),self.assertRaises(RuntimeError):
                        if decrypt:storage.decrypt_file(encoded,dest,KEY,overwrite=True,backend=engine)
                        else:storage.encrypt_file(source,dest,KEY,chunk_size=65536,overwrite=True,backend=engine)
                    self.assertTrue(engine.coordinator.closed);self.drained(engine)
                    self.assertEqual(dest.read_bytes(),b'preserve');self.assertFalse(list(folder.glob('.coldsteel-*.tmp')))
    def test_05_worker_and_write_failures_drain_pending_requests(self):
        original=storage._sector_record
        def failed(item,backend,**kwargs):
            if item[0]==0:raise RuntimeError('Injected authentication worker failure')
            return original(item,backend,**kwargs)
        with ParallelGPU(workers=4,max_in_flight=12) as engine:
            requests=[(i,1,bytes(512)) for i in range(24)]
            with patch('coldsteel_ufn.storage._sector_record',failed),self.assertRaisesRegex(RuntimeError,'worker failure'):
                storage.seal_sectors(KEY,VOLUME,requests,backend=engine)
            self.drained(engine)
            self.assertEqual(len(storage.seal_sectors(KEY,VOLUME,requests[:2],backend=engine)),2)
        with work_area(self.work) as folder,ParallelGPU(workers=4,max_in_flight=12) as engine:
            source=folder/'plain';source.write_bytes(fixture(b'pipeline-write',16385));dest=folder/'dest';dest.write_bytes(b'preserve')
            original_stage=storage._staged_output
            @contextmanager
            def failed_stage(*args):
                with original_stage(*args) as handle:
                    class Broken:
                        calls=0
                        def write(self,data):
                            self.calls+=1
                            if self.calls>1:raise OSError('Injected pipeline write failure')
                            return handle.write(data)
                    yield Broken()
            with patch('coldsteel_ufn.storage._staged_output',failed_stage),self.assertRaises(OSError):
                storage.encrypt_file(source,dest,KEY,overwrite=True,backend=engine)
            self.assertEqual(dest.read_bytes(),b'preserve');self.assertFalse(list(folder.glob('.coldsteel-*.tmp')));self.drained(engine)
    def test_06_bounds_abandonment_and_source_failure(self):
        for workers,window in ((1,1),(1,8),(4,1),(4,3),(8,16)):
            closed=[False]
            def source():
                try:yield from range(20)
                finally:closed[0]=True
            def block(item,backend):backend.gpu_blocks(KEY,bytes(16));return item
            with ParallelGPU(workers=workers,max_in_flight=window) as engine:
                with engine._ordered(block,source()) as values:self.assertEqual(next(values),0)
                self.assertTrue(closed[0]);self.drained(engine)
                def broken():yield 0;yield 1;raise OSError('Input iterator failed')
                with self.assertRaises(OSError):
                    with engine._ordered(block,broken()) as values:list(values)
                self.drained(engine)
                with engine._ordered(block,[7]) as values:self.assertEqual(list(values),[7])
                type(self).stats.append(engine.stats)
    def test_07_options_ownership_snapshots_and_real_cli(self):
        for kwargs in ({'workers':0},{'workers':33},{'workers':True},{'max_in_flight':0},{'max_in_flight':129}):
            with self.assertRaises(ValueError):ParallelGPU(**kwargs)
        with ParallelGPU(workers=2,max_in_flight=3) as engine:
            with ThreadPoolExecutor(max_workers=1) as pool:
                with self.assertRaises(RuntimeError):pool.submit(storage.seal_sectors,KEY,VOLUME,[],backend=engine).result()
            def mutable():
                data=bytearray(512)
                for i in range(8):data[:]=bytes([i])*512;yield i,4,data
                data[:]=bytes([255])*512
            frozen=[(i,4,bytes([i])*512) for i in range(8)]
            self.assertEqual(storage.seal_sectors(KEY,VOLUME,mutable(),backend=engine),storage.seal_sectors(KEY,VOLUME,frozen,backend='native'))
            self.assertEqual(storage.seal_sectors(KEY,VOLUME,[],backend=engine),[])
            with self.assertRaises(ValueError):storage.seal_sectors(KEY,VOLUME,[frozen[0],frozen[0]],backend=engine)
            with self.assertRaises(ValueError):storage.seal_sectors(KEY,VOLUME,[],backend=engine,workers=2)
            self.drained(engine)
        with work_area(self.work) as folder:
            keyfile=folder/'public.key';keyfile.write_bytes(KEY);source=folder/'plain';source.write_bytes(fixture(b'pipeline-cli',65537))
            encoded=folder/'encoded';restored=folder/'restored'
            base=[sys.executable,'-B',str(REFERENCE/'run.py')]
            for command,a,b in (('encrypt',source,encoded),('decrypt',encoded,restored)):
                args=[command,'--key-file',str(keyfile),'--backend','gpu-parallel','--workers','4','--max-in-flight','8']
                if command=='encrypt':args+=['--chunk-size','65536']
                run=subprocess.run(base+args+[str(a),str(b)],capture_output=True,text=True,timeout=30)
                self.assertEqual(run.returncode,0,run.stderr)
            self.assertEqual(restored.read_bytes(),source.read_bytes())
            run=subprocess.run(base+['block-encrypt','--key-file',str(keyfile),'--backend','gpu-parallel','00'*16],capture_output=True,text=True)
            self.assertEqual(run.returncode,2)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',type=Path,required=True);parser.add_argument('--work-dir',type=Path,required=True)
    args=parser.parse_args()
    if args.report.exists():raise FileExistsError(args.report)
    PipelineTests.work=args.work_dir;start=time.perf_counter()
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(PipelineTests))
    record=dict(passed=result.wasSuccessful(),tests_run=result.testsRun,errors=len(result.errors),failures=len(result.failures),elapsed_seconds=time.perf_counter()-start,
        runtime_source_sha256=runtime_hashes(),benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (Path(__file__),Path(__file__).with_name('performance_support.py'))},
        session_stats=PipelineTests.stats,public_fixtures_only=True,cryptanalysis_performed=False)
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('x',encoding='utf-8',newline='\n') as out:json.dump(record,out,indent=2);out.write('\n')
    return 0 if result.wasSuccessful() else 1
if __name__=='__main__':raise SystemExit(main())
