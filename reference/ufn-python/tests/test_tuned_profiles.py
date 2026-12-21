# SPDX-License-Identifier: Apache-2.0
"""Validate selected host-specific settings while retaining authentication."""
import argparse,hashlib,json,sys,time,unittest
from pathlib import Path
from unittest.mock import patch
from performance_support import (KEY,VOLUME,REFERENCE,ParallelNative,Backend,fixture,sha,work_area,
                                  verify_runtime,runtime_hashes,choose)
from coldsteel_ufn import InvalidCiphertext
from coldsteel_ufn.storage import encrypt_file,decrypt_file,seal_sectors,open_sectors

class ProfileTests(unittest.TestCase):
    profile=None
    work=None
    stats=[]
    def test_01_selection_tradeoff_and_workload_separation(self):
        def row(kind,w,q,seconds):
            return dict(kind=kind,workers=w,max_in_flight=q,encrypt={'wall_seconds':seconds/2},decrypt={'wall_seconds':seconds/2})
        rows=[row('file',8,16,1.00),row('file',4,8,1.04),row('file',2,4,1.12),row('sectors',1,1,0.001)]
        selected,_=choose(rows,'file');self.assertEqual((selected['workers'],selected['max_in_flight']),(4,8))
        selected,_=choose([row('file',8,8,1.04),row('file',8,16,1.00)],'file')
        self.assertEqual(selected['max_in_flight'],8)
        with self.assertRaises(ValueError):choose([],'file')
    def test_02_runtime_profile_identity_and_options(self):
        verify_runtime(self.profile['host']['runtime_source_sha256'])
        altered=runtime_hashes();altered[next(iter(altered))]='0'*64
        with self.assertRaises(RuntimeError):verify_runtime(altered)
        self.assertFalse(self.profile['runtime_defaults_changed']);self.assertFalse(self.profile['automatically_loaded'])
        for kind in ('file','sectors'):
            cfg=self.profile['profiles'][kind]
            with ParallelNative(workers=cfg['workers'],max_in_flight=cfg['max_in_flight']) as pool:
                self.assertEqual(pool.stats['active_jobs'],0)
    def test_03_file_interoperability_selected_profile(self):
        cfg=self.profile['profiles']['file']
        with work_area(self.work) as folder,ParallelNative(workers=cfg['workers'],max_in_flight=cfg['max_in_flight']) as pool,Backend('gpu') as gpu:
            source=folder/'plain.bin';data=fixture(b'selected-file',1048593);source.write_bytes(data)
            outputs={}
            for name,backend in (('native','native'),('tuned',pool),('gpu',gpu)):
                path=folder/(name+'.cs')
                with patch('coldsteel_ufn.storage.os.urandom',lambda n:bytes(range(n))):
                    encrypt_file(source,path,KEY,chunk_size=65536,backend=backend)
                outputs[name]=path
            self.assertEqual(outputs['native'].read_bytes(),outputs['tuned'].read_bytes())
            self.assertEqual(outputs['native'].read_bytes(),outputs['gpu'].read_bytes())
            for name,backend,producer in (('tuned',pool,'gpu'),('gpu',gpu,'tuned')):
                restored=folder/(name+'.bin');decrypt_file(outputs[producer],restored,KEY,backend=backend)
                self.assertEqual(restored.read_bytes(),data)
            self.assertLessEqual(pool.stats['peak_in_flight'],cfg['max_in_flight'])
            self.assertEqual(pool.stats['active_jobs'],0);type(self).stats.append(pool.stats)
    def test_04_completion_failure_preserves_output(self):
        cfg=self.profile['profiles']['file']
        with work_area(self.work) as folder,ParallelNative(workers=cfg['workers'],max_in_flight=cfg['max_in_flight']) as pool,Backend('gpu') as gpu:
            source=folder/'plain.bin';source.write_bytes(fixture(b'selected-failure',131073))
            encoded=folder/'encoded.cs';encrypt_file(source,encoded,KEY,chunk_size=65536,backend=pool)
            bad=bytearray(encoded.read_bytes());bad[-1]^=1;encoded.write_bytes(bad)
            for name,backend in (('tuned',pool),('gpu',gpu)):
                for existing in (False,True):
                    dest=folder/f'{name}-{existing}.bin'
                    if existing:dest.write_bytes(b'preserve existing')
                    with self.assertRaises(InvalidCiphertext):decrypt_file(encoded,dest,KEY,overwrite=existing,backend=backend)
                    if existing:self.assertEqual(dest.read_bytes(),b'preserve existing')
                    else:self.assertFalse(dest.exists())
                    self.assertFalse(list(folder.glob('.coldsteel-*.tmp')))
            self.assertEqual(pool.stats['active_jobs'],0)
    def test_05_sector_batch_equality_and_all_or_nothing(self):
        cfg=self.profile['profiles']['sectors']
        with ParallelNative(workers=cfg['workers'],max_in_flight=cfg['max_in_flight']) as pool,Backend('gpu') as gpu:
            requests=[(100+i*3,7,fixture(f'selected-sector-{i}'.encode(),512)) for i in range(128)]
            expected=seal_sectors(KEY,VOLUME,requests,backend='native')
            actual=seal_sectors(KEY,VOLUME,requests,backend=pool);self.assertEqual(actual,expected)
            self.assertEqual(seal_sectors(KEY,VOLUME,requests,backend=gpu),expected)
            opens=[(row[0],row[1],blob) for row,blob in zip(requests,expected,strict=True)]
            for backend in (pool,gpu):self.assertEqual(open_sectors(KEY,VOLUME,opens,backend=backend),[row[2] for row in requests])
            row=opens[-1];bad=bytearray(row[2]);bad[-1]^=1;opens[-1]=(row[0],row[1],bytes(bad))
            for backend in (pool,gpu):
                sentinel=object();result=sentinel
                with self.assertRaises(InvalidCiphertext):result=open_sectors(KEY,VOLUME,opens,backend=backend)
                self.assertIs(result,sentinel)
            self.assertEqual(pool.stats['active_jobs'],0);self.assertLessEqual(pool.stats['peak_in_flight'],cfg['max_in_flight'])
            type(self).stats.append(pool.stats)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profiles',type=Path,required=True);parser.add_argument('--report',type=Path,required=True)
    parser.add_argument('--work-dir',type=Path,required=True);args=parser.parse_args()
    if args.report.exists():raise FileExistsError(args.report)
    ProfileTests.profile=json.loads(args.profiles.read_text(encoding='utf-8'));ProfileTests.work=args.work_dir
    start=time.perf_counter();result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ProfileTests))
    report=dict(passed=result.wasSuccessful(),tests_run=result.testsRun,failures=len(result.failures),errors=len(result.errors),
        elapsed_seconds=time.perf_counter()-start,profile_sha256=sha(args.profiles),runtime_source_sha256=runtime_hashes(),
        benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (Path(__file__),Path(__file__).with_name('performance_support.py'))},
        selected_session_stats=ProfileTests.stats,public_fixtures_only=True,cryptanalysis_performed=False)
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('x',encoding='utf-8',newline='\n') as out:json.dump(report,out,indent=2);out.write('\n')
    return 0 if result.wasSuccessful() else 1
if __name__=='__main__':raise SystemExit(main())
