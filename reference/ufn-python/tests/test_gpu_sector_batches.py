# SPDX-License-Identifier: Apache-2.0
"""Independent-key GPU batch equivalence, isolation, limits and failed-publication checks."""
from pathlib import Path
from unittest.mock import patch
import argparse,json,time,unittest
from performance_support import KEY,VOLUME,REFERENCE,fixture,sha,runtime_hashes,work_area
from coldsteel_ufn import ParallelGPU
from coldsteel_ufn.native import NativeCipher
from coldsteel_ufn.opencl import OpenCLGPU,OpenCLError
from coldsteel_ufn.storage import seal_sectors,open_sectors,encrypt_file,decrypt_file

def expected(rows):
    output=[]
    for key,data in rows:
        with NativeCipher(key) as cipher:output.append(cipher.encrypt_blocks(data))
    return output

class SectorBatchTests(unittest.TestCase):
    work=None;observations=[]
    def drained(self,engine):
        s=engine.stats;self.assertEqual(s['active_jobs'],0);self.assertEqual(s['gpu_requests_pending'],0)
        self.assertEqual(s['gpu_requests_submitted'],s['gpu_requests_completed'])
        self.assertEqual(s['worker_sessions_created'],s['worker_sessions_closed'])
        self.assertLessEqual(s['peak_gpu_requests_pending'],engine.workers)
        self.assertLessEqual(s['peak_gpu_batch_requests'],engine.max_gpu_batch_requests)
        self.assertFalse(s['cpu_fallback']);self.assertTrue(engine._requests.empty())
    def test_01_independent_mapping_boundaries_and_single_key_state(self):
        probe=fixture(b'single-prefix-control',48)
        with NativeCipher(KEY) as cipher:single=cipher.encrypt_blocks(probe)
        with OpenCLGPU(KEY) as gpu:
            for sizes in ([0,1,31,32,256,511],[256]*16,[1]*16,[4096],[0,0],[],[32,256,1]):
                rows=[(fixture(f'independent-key-{i}'.encode(),32),fixture(f'data-{i}-{size}'.encode(),size*16)) for i,size in enumerate(sizes)]
                self.assertEqual(gpu.encrypt_independent(rows),expected(rows))
                self.assertEqual(gpu.encrypt_blocks(probe),single)
                type(self).observations.append(dict(requests=len(rows),blocks=sum(sizes),timing=dict(gpu.batch_timings)))
        self.assertFalse(gpu.cleanup_errors)
    def test_02_invalid_input_limits_do_not_change_single_prefix(self):
        with OpenCLGPU(KEY) as gpu:
            for bad in ([b'bad'],[(bytes(31),bytes(16))],[(KEY,bytes(17))],[(KEY,bytes(65536)),(KEY,bytes(16))],[(KEY,bytes(16))]*17):
                with self.assertRaises((TypeError,ValueError)):gpu.encrypt_independent(bad)
            seen=[0]
            def infinite():
                while True:seen[0]+=1;yield KEY,bytes(16)
            with self.assertRaises(ValueError):gpu.encrypt_independent(infinite())
            self.assertEqual(seen[0],17)
            with NativeCipher(KEY) as native:self.assertEqual(gpu.encrypt_blocks(bytes(16)),native.encrypt_blocks(bytes(16)))
    def test_03_configured_batch_limits_and_authenticated_mixed_sectors(self):
        requests=[(i*7,10+i,fixture(f'sector-batch-{i}'.encode(),4096 if i%2 else 512)) for i in range(64)]
        oracle=seal_sectors(KEY,VOLUME,requests,backend='native')
        for maximum in (1,2,4,8,16):
            with ParallelGPU(workers=8,max_in_flight=32,max_gpu_batch_requests=maximum) as engine:
                records=seal_sectors(KEY,VOLUME,requests,backend=engine);self.assertEqual(records,oracle)
                opens=[(r[0],r[1],blob) for r,blob in zip(requests,oracle,strict=True)]
                self.assertEqual(open_sectors(KEY,VOLUME,opens,backend=engine),[r[2] for r in requests])
                self.drained(engine);self.assertFalse(engine.metadata['wait_to_fill_gpu_batch'])
                if maximum==1:self.assertEqual(engine.stats['gpu_multi_key_batches'],0)
                else:self.assertGreater(engine.stats['gpu_multi_key_batches'],0)
                type(self).observations.append(dict(maximum=maximum,stats=engine.stats))
    def test_04_multi_key_failure_or_bad_shape_preserves_staged_output(self):
        with work_area(self.work) as folder:
            source=folder/'plain';source.write_bytes(fixture(b'late-multikey-fault',131073));encoded=folder/'encoded'
            encrypt_file(source,encoded,KEY,chunk_size=4096,backend='native')
            for decrypt,bad_shape in ((False,False),(True,False),(False,True)):
                dest=folder/f'dest-{decrypt}-{bad_shape}';dest.write_bytes(b'preserve')
                with ParallelGPU(workers=8,max_in_flight=32) as engine:
                    original=engine.coordinator.gpu_blocks_many;calls=[]
                    def fail(rows):
                        rows=list(rows);calls.append(len(rows))
                        if bad_shape:return [b'']
                        if len(calls)>1:raise RuntimeError('Injected independent GPU batch failure')
                        return original(rows)
                    with patch.object(engine.coordinator,'gpu_blocks_many',fail),self.assertRaises(RuntimeError):
                        if decrypt:decrypt_file(encoded,dest,KEY,overwrite=True,backend=engine)
                        else:encrypt_file(source,dest,KEY,chunk_size=4096,overwrite=True,backend=engine)
                    self.assertGreater(len(calls),0);self.assertTrue(engine.coordinator.closed);self.drained(engine)
                    self.assertEqual(dest.read_bytes(),b'preserve');self.assertFalse(list(folder.glob('.coldsteel-*.tmp')))
    def test_05_mixed_request_sizes_partitioning_and_early_exit(self):
        rows=[(fixture(f'mixed-key-{i}'.encode(),32),fixture(f'mixed-{i}'.encode(),n*16)) for i,n in enumerate((4096,32,256,0,4097,1,256,32,4096,1,32,256))]
        oracle=expected(rows)
        with ParallelGPU(workers=8,max_in_flight=16) as engine:
            original=engine.coordinator.gpu_blocks_many;observed=[]
            def inspect(items):
                items=list(items);observed.append((len(items),sum(len(data)//16 for _,data in items)))
                self.assertLessEqual(len(items),8);self.assertLessEqual(observed[-1][1],4096)
                return original(items)
            def encrypt(item,backend):return backend.gpu_blocks(*item)
            with patch.object(engine.coordinator,'gpu_blocks_many',inspect):
                with engine._ordered(encrypt,rows) as values:self.assertEqual(list(values),oracle)
                with engine._ordered(encrypt,rows) as values:self.assertEqual(next(values),oracle[0])
            self.drained(engine);self.assertTrue(all(n<=8 and blocks<=4096 for n,blocks in observed))
            type(self).observations.append(dict(mixed_partitions=observed,stats=engine.stats))
    def test_06_configuration_and_partial_allocation_cleanup(self):
        for bad in (0,17,True,1.5):
            with self.assertRaises(ValueError):ParallelGPU(max_gpu_batch_requests=bad)
        gpu=OpenCLGPU(KEY);original=gpu._buffer;calls=[0]
        def failed(size):
            calls[0]+=1
            if calls[0]==3:raise OpenCLError('Injected partial batch-buffer allocation failure')
            return original(size)
        with patch.object(gpu,'_buffer',failed),self.assertRaisesRegex(OpenCLError,'partial batch-buffer'):
            gpu.encrypt_independent([(KEY,bytes(16)),(bytes(32),bytes(16))])
        self.assertTrue(gpu.closed);self.assertFalse(gpu.cleanup_errors);self.assertFalse(gpu._resources);self.assertFalse(gpu._buffers)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',type=Path,required=True);parser.add_argument('--work-dir',type=Path,required=True)
    args=parser.parse_args()
    if args.report.exists():raise FileExistsError(args.report)
    SectorBatchTests.work=args.work_dir;start=time.perf_counter()
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(SectorBatchTests))
    record=dict(passed=result.wasSuccessful(),tests_run=result.testsRun,errors=len(result.errors),failures=len(result.failures),elapsed_seconds=time.perf_counter()-start,
        runtime_source_sha256=runtime_hashes(),benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (Path(__file__),Path(__file__).with_name('performance_support.py'))},
        observations=SectorBatchTests.observations,public_fixtures_only=True,cryptanalysis_performed=False)
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('x',encoding='utf-8',newline='\n') as out:json.dump(record,out,indent=2);out.write('\n')
    return 0 if result.wasSuccessful() else 1
if __name__=='__main__':raise SystemExit(main())
