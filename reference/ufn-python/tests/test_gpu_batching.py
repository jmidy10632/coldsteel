# SPDX-License-Identifier: Apache-2.0
"""GPU batching correctness, key changes, boundary handling and staged failure."""
from pathlib import Path
from unittest.mock import patch
import argparse,json,unittest,time
from performance_support import (KEY,VOLUME,REFERENCE,Backend,ParallelNative,fixture,sha,
    runtime_hashes,work_area)
from coldsteel_ufn.opencl import OpenCLGPU,DEFAULT_CHUNK_BLOCKS,MAX_CHUNK_BLOCKS
from coldsteel_ufn.native import NativeCipher
from coldsteel_ufn.storage import encrypt_file,decrypt_file,seal_sectors,open_sectors

class BatchTests(unittest.TestCase):
    work=None
    observations=[]
    def test_01_argument_limits_and_batch_boundaries(self):
        for bad in (0,-1,4097,True,1.5):
            with self.assertRaises((ValueError,TypeError)):OpenCLGPU(KEY,chunk_blocks=bad)
        with NativeCipher(KEY) as native:
            for chunk in (128,256,512,1024,2048,4096):
                with OpenCLGPU(KEY,chunk_blocks=chunk) as gpu:
                    for n in (0,1,chunk-1,chunk,chunk+1):
                        plain=fixture(f'batch-{chunk}-{n}'.encode(),n*16);encoded=native.encrypt_blocks(plain)
                        self.assertEqual(gpu.encrypt_blocks(plain),encoded)
                        self.assertEqual(gpu.decrypt_blocks(encoded),plain)
                        self.assertEqual(gpu.timings['dispatches'],(n+chunk-1)//chunk)
                    with self.assertRaises(ValueError):gpu.encrypt_blocks(bytes(17))
                    type(self).observations.append(dict(chunk_blocks=chunk,last_timing=gpu.timings))
                self.assertFalse(gpu.cleanup_errors)
    def test_02_large_multichunk_tail_and_rekey(self):
        plain=fixture(b'large-tail',8193*16)
        with OpenCLGPU(KEY) as gpu:
            self.assertEqual(gpu.chunk_blocks,DEFAULT_CHUNK_BLOCKS)
            for key in (KEY,bytes(32),KEY):
                gpu.set_key(key)
                with NativeCipher(key) as native:encoded=native.encrypt_blocks(plain)
                self.assertEqual(gpu.encrypt_blocks(plain),encoded)
                self.assertEqual(gpu.timings['dispatches'],3)
                self.assertEqual(gpu.decrypt_blocks(encoded),plain)
            self.assertLessEqual(max(size for _,size in gpu._buffers),4096*32)
            self.assertEqual(gpu.metadata['max_chunk_blocks'],MAX_CHUNK_BLOCKS)
        self.assertFalse(gpu.cleanup_errors)
        with self.assertRaises(RuntimeError):gpu.encrypt_blocks(bytes(16))
    def test_03_partial_file_work_before_device_failure(self):
        with work_area(self.work) as folder:
            source=folder/'plain.bin';source.write_bytes(fixture(b'late-device-failure',131073))
            encoded=folder/'native.cs'
            with ParallelNative(workers=16,max_in_flight=16) as cpu:encrypt_file(source,encoded,KEY,chunk_size=65536,backend=cpu)
            for decrypt in (False,True):
                destination=folder/f'dest-{decrypt}.bin';destination.write_bytes(b'preserve existing destination')
                with Backend('gpu') as backend:
                    backend.gpu_blocks(KEY,bytes(16));original=backend._gpu._launch;calls=[]
                    def fail_later(name,count,args):
                        if name=='coldsteel_blocks':
                            calls.append(count)
                            if len(calls)==2:raise RuntimeError('Injected second-record GPU failure')
                        return original(name,count,args)
                    with patch.object(backend._gpu,'_launch',fail_later):
                        with self.assertRaisesRegex(RuntimeError,'second-record'):
                            if decrypt:decrypt_file(encoded,destination,KEY,overwrite=True,backend=backend)
                            else:encrypt_file(source,destination,KEY,chunk_size=65536,overwrite=True,backend=backend)
                    self.assertEqual(calls,[4096,4096]);self.assertTrue(backend.closed)
                    self.assertFalse(backend.stats['cpu_fallback'])
                    self.assertEqual(destination.read_bytes(),b'preserve existing destination')
                    self.assertFalse(list(folder.glob('.coldsteel-*.tmp')))
    def test_04_record_key_isolation_and_real_single_dispatch(self):
        requests=[(i*7,12+i,fixture(f'batch-sector-{i}'.encode(),4096)) for i in range(12)]
        with ParallelNative(workers=16,max_in_flight=32) as cpu,Backend('gpu') as gpu:
            expected=seal_sectors(KEY,VOLUME,requests,backend=cpu)
            actual=seal_sectors(KEY,VOLUME,requests,backend=gpu);self.assertEqual(actual,expected)
            self.assertEqual(gpu._gpu.timings['dispatches'],1)
            opens=[(r[0],r[1],blob) for r,blob in zip(requests,actual,strict=True)]
            self.assertEqual(open_sectors(KEY,VOLUME,opens,backend=cpu),[r[2] for r in requests])
            self.assertEqual(open_sectors(KEY,VOLUME,opens,backend=gpu),[r[2] for r in requests])
            self.assertEqual(gpu.stats['gpu_ctr_calls'],24)
            self.assertFalse(gpu._resources)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',type=Path,required=True)
    parser.add_argument('--work-dir',type=Path,required=True);args=parser.parse_args()
    if args.report.exists():raise FileExistsError(args.report)
    BatchTests.work=args.work_dir;start=time.perf_counter()
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(BatchTests))
    report=dict(passed=result.wasSuccessful(),tests_run=result.testsRun,errors=len(result.errors),failures=len(result.failures),
        elapsed_seconds=time.perf_counter()-start,runtime_source_sha256=runtime_hashes(),
        benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (Path(__file__),Path(__file__).with_name('performance_support.py'))},
        observations=BatchTests.observations,public_fixtures_only=True,cryptanalysis_performed=False)
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('x',encoding='utf-8',newline='\n') as out:json.dump(report,out,indent=2);out.write('\n')
    return 0 if result.wasSuccessful() else 1
if __name__=='__main__':raise SystemExit(main())
