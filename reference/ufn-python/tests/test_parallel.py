# SPDX-License-Identifier: Apache-2.0
"""Public-fixture tests for bounded parallel authenticated storage."""
import argparse,hashlib,json,subprocess,sys,tempfile,threading,time,unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from coldsteel_ufn import Backend,ParallelNative,InvalidCiphertext
from coldsteel_ufn import storage
from coldsteel_ufn.storage import encrypt_file,decrypt_file,seal_sector,open_sector,seal_sectors,open_sectors,HEADER

def fixture(label,n):return hashlib.shake_256(b'COLDSTEEL-public-parallel/'+label).digest(n)

class ParallelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=bytes(range(32));cls.volume=bytes(range(16))
        cls.work=Path.cwd()/'work/coldsteel-parallel-v0.3';cls.work.mkdir(parents=True,exist_ok=True)
        cls.temporary=tempfile.TemporaryDirectory(prefix='validation-',dir=cls.work)
        cls.folder=Path(cls.temporary.name).resolve();assert cls.folder.is_relative_to(cls.work.resolve())
        cls.stats=[]
    @classmethod
    def tearDownClass(cls):
        assert cls.folder.is_relative_to(cls.work.resolve()) and cls.folder!=cls.work.resolve()
        cls.temporary.cleanup()
    def test_01_archived_v02_format_vectors(self):
        vectors=json.loads((ROOT/'tests/storage-vectors-v0.2.json').read_text())
        self.assertTrue(vectors['public_fixtures_only'])
        data=hashlib.shake_256(b'COLDSTEEL-legacy-storage-fixture').digest(4097)
        source=self.folder/'golden.bin';source.write_bytes(data)
        expected=bytes.fromhex(vectors['file']['ciphertext_hex'])
        for workers,window in ((1,1),(4,3)):
            with ParallelNative(workers=workers,max_in_flight=window) as engine:
                dest=self.folder/f'golden-{workers}.cs';restored=self.folder/f'golden-{workers}.bin'
                with patch('coldsteel_ufn.storage.os.urandom',lambda n:bytes(range(n))):
                    encrypt_file(source,dest,self.key,backend=engine)
                self.assertEqual(dest.read_bytes(),expected)
                decrypt_file(dest,restored,self.key,backend=engine)
                self.assertEqual(restored.read_bytes(),data)
                for row in vectors['sectors']:
                    plain=hashlib.shake_256(b'COLDSTEEL-legacy-sector'+str(row['size']).encode()).digest(row['size'])
                    record=bytes.fromhex(row['record_hex'])
                    self.assertEqual(seal_sectors(self.key,self.volume,[(17,19,plain)],backend=engine),[record])
                    self.assertEqual(open_sectors(self.key,self.volume,[(17,19,record)],backend=engine),[plain])
                self.assertLessEqual(engine.stats['peak_in_flight'],window)
                type(self).stats.append(engine.stats)
    def test_02_file_boundaries_and_cross_backends(self):
        with ParallelNative(workers=4,max_in_flight=5) as engine,Backend('native') as native,Backend('gpu') as gpu:
            for size,chunk in ((0,4096),(1,4096),(4096,4096),(4097,4096),(16385,16384),(131073,65536)):
                source=self.folder/f'boundary-{size}.bin';data=fixture(f'file-{size}'.encode(),size);source.write_bytes(data)
                produced=[]
                for name,backend in (('native',native),('parallel',engine)):
                    path=self.folder/f'boundary-{size}-{name}.cs'
                    with patch('coldsteel_ufn.storage.os.urandom',lambda n:bytes(range(n))):
                        encrypt_file(source,path,self.key,chunk_size=chunk,backend=backend)
                    produced.append(path)
                self.assertEqual(produced[0].read_bytes(),produced[1].read_bytes())
                for name,backend,encoded in (('parallel',engine,produced[0]),('gpu',gpu,produced[1]),('native',native,produced[1])):
                    path=self.folder/f'boundary-{size}-restored-{name}.bin'
                    decrypt_file(encoded,path,self.key,backend=backend)
                    self.assertEqual(path.read_bytes(),data)
            self.assertEqual(engine.stats['active_jobs'],0)
            self.assertGreater(engine.stats['peak_active_jobs'],1)
            self.assertFalse(gpu.stats['cpu_fallback'])
            type(self).stats.append(engine.stats)
    def test_03_file_tampering_never_publishes(self):
        source=self.folder/'tamper.bin';source.write_bytes(fixture(b'tamper',8193))
        encoded=self.folder/'tamper.cs';encrypt_file(source,encoded,self.key,backend='native')
        data=encoded.read_bytes();start=HEADER.size+16;mutations=[]
        for pos in (0,HEADER.size,start,start+16,len(data)-1):
            bad=bytearray(data);bad[pos]^=1;mutations.append(bytes(bad))
        mutations += [data[:-1],data+b'x',data[:start]+data[start+4112:start+8224]+data[start:start+4112]+data[start+8224:]]
        with ParallelNative(workers=3,max_in_flight=4) as engine:
            for index,bad in enumerate(mutations):
                broken=self.folder/f'bad-{index}.cs';broken.write_bytes(bad)
                dest=self.folder/f'denied-{index}.bin'
                with self.assertRaises(InvalidCiphertext):decrypt_file(broken,dest,self.key,backend=engine)
                self.assertFalse(dest.exists())
                dest.write_bytes(b'keep existing')
                with self.assertRaises(InvalidCiphertext):decrypt_file(broken,dest,self.key,overwrite=True,backend=engine)
                self.assertEqual(dest.read_bytes(),b'keep existing')
                self.assertEqual(engine.stats['active_jobs'],0)
                self.assertFalse(list(self.folder.glob('.coldsteel-*.tmp')))
            with self.assertRaises(InvalidCiphertext):decrypt_file(encoded,self.folder/'bad-key',bytes(32),backend=engine)
            recovered=self.folder/'after-failure.bin';decrypt_file(encoded,recovered,self.key,backend=engine)
            self.assertEqual(recovered.read_bytes(),source.read_bytes())
            type(self).stats.append(engine.stats)
    def test_04_worker_errors_and_resource_isolation(self):
        source=self.folder/'worker.bin';source.write_bytes(fixture(b'worker',12289))
        encoded=self.folder/'worker.cs';encrypt_file(source,encoded,self.key,backend='native')
        original=storage._file_record;observed=[];lock=threading.Lock()
        def failure(item,backend,**kwargs):
            with lock:observed.append((backend,threading.get_ident()))
            if item[0]==1:raise RuntimeError('Injected native record failure')
            return original(item,backend,**kwargs)
        with ParallelNative(workers=3,max_in_flight=4) as engine:
            for decrypt in (False,True):
                dest=self.folder/f'worker-denied-{decrypt}';dest.write_bytes(b'keep existing')
                with patch('coldsteel_ufn.storage._file_record',failure),self.assertRaises(RuntimeError):
                    if decrypt:decrypt_file(encoded,dest,self.key,overwrite=True,backend=engine)
                    else:encrypt_file(source,dest,self.key,overwrite=True,backend=engine)
                self.assertEqual(dest.read_bytes(),b'keep existing')
                self.assertEqual(engine.stats['active_jobs'],0)
                self.assertFalse(list(self.folder.glob('.coldsteel-*.tmp')))
            self.assertTrue(observed)
            self.assertEqual(len({id(b) for b,_ in observed}),len(observed))
            self.assertTrue(all(b.closed and not b._resources and b._owner==owner for b,owner in observed))
            self.assertFalse(engine.coordinator._resources)
            good=self.folder/'worker-good.bin';decrypt_file(encoded,good,self.key,backend=engine)
            self.assertEqual(good.read_bytes(),source.read_bytes())
    def test_05_write_failure_cleanup(self):
        source=self.folder/'write.bin';source.write_bytes(fixture(b'write',16385))
        original=storage._staged_output
        @contextmanager
        def failed_stage(*args):
            with original(*args) as handle:
                class Broken:
                    calls=0
                    def write(self,data):
                        self.calls+=1
                        if self.calls>1:raise OSError('Injected staged write failure')
                        return handle.write(data)
                yield Broken()
        with ParallelNative(workers=3,max_in_flight=4) as engine:
            dest=self.folder/'write-denied';dest.write_bytes(b'keep existing')
            with patch('coldsteel_ufn.storage._staged_output',failed_stage),self.assertRaises(OSError):
                encrypt_file(source,dest,self.key,overwrite=True,backend=engine)
            self.assertEqual(dest.read_bytes(),b'keep existing')
            self.assertEqual(engine.stats['active_jobs'],0)
            self.assertFalse(list(self.folder.glob('.coldsteel-*.tmp')))
    def test_06_sector_batches_order_and_snapshot(self):
        requests=[(100+i*7,20+i,fixture(f'sector-{i}'.encode(),512 if i%2 else 4096)) for i in range(17)]
        expected=seal_sectors(self.key,self.volume,requests,backend='native')
        with ParallelNative(workers=4,max_in_flight=5) as engine,Backend('gpu') as gpu:
            actual=seal_sectors(self.key,self.volume,iter(requests),backend=engine)
            self.assertEqual(actual,expected)
            self.assertEqual(seal_sectors(self.key,self.volume,requests,backend=gpu),expected)
            opened=[(row[0],row[1],record) for row,record in zip(requests,actual,strict=True)]
            self.assertEqual(open_sectors(self.key,self.volume,opened,backend=engine),[row[2] for row in requests])
            self.assertEqual(open_sectors(self.key,self.volume,opened,backend=gpu),[row[2] for row in requests])
            def mutable():
                data=bytearray(512)
                for i in range(7):
                    data[:]=bytes([i])*512
                    yield i,1,data
                data[:]=bytes([255])*512
            frozen=[(i,1,bytes([i])*512) for i in range(7)]
            self.assertEqual(seal_sectors(self.key,self.volume,mutable(),backend=engine),
                             seal_sectors(self.key,self.volume,frozen,backend='native'))
            type(self).stats.append(engine.stats)
    def test_07_sector_failure_is_all_or_nothing(self):
        requests=[(i,2,bytes([i])*512) for i in range(6)]
        records=seal_sectors(self.key,self.volume,requests,backend='native')
        good=[(i,2,record) for i,record in enumerate(records)]
        corrupted=bytearray(records[-1]);corrupted[-1]^=1
        variants=[good[:-1]+[(5,2,bytes(corrupted))],good[:-1]+[(5,3,records[-1])],
                  good[:-1]+[(99,2,records[-1])]]
        with ParallelNative(workers=3,max_in_flight=4) as engine:
            sentinel=object()
            for bad in variants:
                result=sentinel
                with self.assertRaises(InvalidCiphertext):result=open_sectors(self.key,self.volume,bad,backend=engine)
                self.assertIs(result,sentinel);self.assertEqual(engine.stats['active_jobs'],0)
            for key,volume in ((bytes(32),self.volume),(self.key,bytes(16))):
                with self.assertRaises(InvalidCiphertext):open_sectors(key,volume,good,backend=engine)
            self.assertEqual(open_sectors(self.key,self.volume,good,backend=engine),[row[2] for row in requests])
            with self.assertRaises(ValueError):seal_sectors(self.key,self.volume,[requests[0],requests[0]],backend=engine)
            self.assertEqual(seal_sectors(self.key,self.volume,[],backend=engine),[])
            self.assertEqual(open_sectors(self.key,self.volume,[],backend=engine),[])
            for bad in ([b'bad'],[(True,0,bytes(512))],[(1,-1,bytes(512))],[(1,1,bytes(513))]):
                with self.assertRaises((TypeError,ValueError)):seal_sectors(self.key,self.volume,bad,backend=engine)
            # Exercise the count guard without thousands of cryptographic jobs.
            with patch('coldsteel_ufn.storage._sector_record',lambda item,backend,**kw:b'fixture'):
                rows=((i,0,bytes(512)) for i in range(4096))
                self.assertEqual(len(seal_sectors(self.key,self.volume,rows,backend=engine)),4096)
                rows=((i,0,bytes(512)) for i in range(4097))
                with self.assertRaises(ValueError):seal_sectors(self.key,self.volume,rows,backend=engine)
            self.assertEqual(engine.stats['active_jobs'],0)
    def test_08_bounded_ordered_execution_and_abandonment(self):
        completion=[];one=threading.Event();zero=threading.Event();lock=threading.Lock()
        def reverse(item,backend):
            if item==0 and not zero.wait(5):raise TimeoutError('Ordering test timed out')
            if item==1 and not one.wait(5):raise TimeoutError('Ordering test timed out')
            with lock:completion.append(item)
            if item==2:one.set()
            if item==1:zero.set()
            return item
        with ParallelNative(workers=3,max_in_flight=3) as engine:
            with engine._ordered(reverse,range(3)) as values:self.assertEqual(list(values),[0,1,2])
            self.assertEqual(completion,[2,1,0])
            self.assertLessEqual(engine.stats['peak_in_flight'],3)
        for workers,window in ((1,1),(4,1),(4,3),(8,16),(32,128)):
            read=[0];closed=[False]
            def source():
                try:
                    for i in range(31):read[0]+=1;yield i
                finally:closed[0]=True
            with ParallelNative(workers=workers,max_in_flight=window) as engine:
                with engine._ordered(lambda item,backend:item,source()) as values:
                    for count,value in enumerate(values,1):
                        self.assertEqual(value,count-1);self.assertLessEqual(read[0]-count,window)
                self.assertTrue(closed[0]);self.assertLessEqual(engine.stats['peak_in_flight'],window)
                self.assertEqual(engine.stats['active_jobs'],0)
        started=threading.Event();release=threading.Event();closed=[False]
        def slow(item,backend):
            if item==1:
                started.set()
                if not release.wait(5):raise TimeoutError('Drain test timed out')
            return item
        def source():
            try:yield from range(20)
            finally:closed[0]=True
        with ParallelNative(workers=1,max_in_flight=4) as engine:
            with engine._ordered(slow,source()) as values:
                self.assertEqual(next(values),0);self.assertTrue(started.wait(5))
                timer=threading.Timer(0.05,release.set);timer.start()
            timer.join()
            self.assertTrue(closed[0]);self.assertGreaterEqual(engine.stats['cancelled_queued'],1)
            self.assertEqual(engine.stats['active_jobs'],0)
            with self.assertRaises(TypeError):
                with engine._ordered(slow,None):pass
            with engine._ordered(lambda item,backend:item,[7]) as values:self.assertEqual(list(values),[7])
    def test_09_options_ownership_and_cli(self):
        for kwargs in ({'workers':0},{'workers':33},{'workers':True},{'max_in_flight':0},{'max_in_flight':129}):
            with self.assertRaises(ValueError):ParallelNative(**kwargs)
        with self.assertRaises(ValueError):seal_sectors(self.key,self.volume,[],backend='native',workers=2)
        with ParallelNative(workers=2) as engine:
            with self.assertRaises(ValueError):seal_sectors(self.key,self.volume,[],backend=engine,workers=2)
            with ThreadPoolExecutor(max_workers=1) as other:
                job=other.submit(seal_sectors,self.key,self.volume,[],backend=engine)
                with self.assertRaises(RuntimeError):job.result()
        with self.assertRaises(RuntimeError):seal_sectors(self.key,self.volume,[],backend=engine)
        keyfile=self.folder/'public-fixture.key';keyfile.write_bytes(self.key)
        source=self.folder/'cli.bin';source.write_bytes(fixture(b'cli',8193))
        encoded=self.folder/'cli.cs';restored=self.folder/'cli-restored.bin'
        base=[sys.executable,'-B',str(ROOT/'run.py')]
        options=['--backend','native-parallel','--workers','2','--max-in-flight','3','--key-file',str(keyfile)]
        for command,src,dst in (('encrypt',source,encoded),('decrypt',encoded,restored)):
            result=subprocess.run(base+[command,*options,str(src),str(dst)],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(restored.read_bytes(),source.read_bytes())
        result=subprocess.run(base+['block-encrypt','--backend','native-parallel','--key-file',str(keyfile),'00'*16],capture_output=True,text=True)
        self.assertEqual(result.returncode,2)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args()
    if args.report.exists():raise FileExistsError(args.report)
    start=time.perf_counter()
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ParallelTests))
    files=list((ROOT/'coldsteel_ufn').glob('*.py'))+[ROOT/'coldsteel_ufn/coldsteel.cl',Path(__file__),
          ROOT/'tests/storage-vectors-v0.2.json',ROOT/'native/coldsteel_native.c',ROOT/('native/bin/coldsteel_native.dll' if os.name=='nt' else 'native/bin/libcoldsteel_native.dylib' if sys.platform=='darwin' else 'native/bin/libcoldsteel_native.so')]
    record=dict(passed=result.wasSuccessful(),tests_run=result.testsRun,failures=len(result.failures),errors=len(result.errors),
        elapsed_seconds=time.perf_counter()-start,source_sha256={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)},
        session_stats=ParallelTests.stats,public_fixtures_only=True,cryptanalysis_performed=False,security_margin_established=False,
        checks=['Archived v0.2 golden storage format compatibility','File chunk boundaries, cross-backend equality and ordered staged output',
                'Tamper, worker/device-independent errors and write failures preserve destinations','Per-job native state ownership and cleanup',
                'Sector batch ordering, immutable input snapshots and all-or-nothing API return','Queue bounds, forced out-of-order completion, cancellation/drain and iterator cleanup',
                'Limits, owner thread, session reuse and parallel CLI'])
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('x',encoding='utf-8',newline='\n') as f:json.dump(record,f,indent=2);f.write('\n')
    return 0 if result.wasSuccessful() else 1
if __name__=='__main__':raise SystemExit(main())
