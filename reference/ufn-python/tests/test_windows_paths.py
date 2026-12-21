# SPDX-License-Identifier: Apache-2.0
"""Long local paths, exact cleanup ownership and real-junction refusal checks."""
from pathlib import Path
from datetime import datetime,timezone
import argparse,json,os,sys,time,unittest
from performance_support import REFERENCE,REPO,fixture,metadata,sha,work_area
from coldsteel_ufn import journal_windows as win
from coldsteel_ufn.filesystem import io_path
from coldsteel_ufn.journal import RecoveryStore
from coldsteel_ufn.storage import encrypt_file,decrypt_file
from coldsteel_ufn import InvalidCiphertext
from test_journal_guards import seed
from windows_junction import create_junction,remove_junction

class Paths(unittest.TestCase):
    physical_junction=None
    def setUp(self):
        self.area=work_area(self.work);self.base=self.area.__enter__()
        self.deep=self.base/('unicode-'+chr(0x96ea)+'x'*65)/('b'*75)/('c'*75)
        self.deep.mkdir(parents=True);self.out=self.deep/'out';self.out.mkdir()
        self.assertGreater(len(str(win.canonical(self.deep))),320)
    def tearDown(self):self.area.__exit__(None,None,None)
    def test_01_plain_and_extended_names_match(self):
        p=self.out/'plain';io_path(str(win.canonical(p))).write_bytes(b'public')
        self.assertEqual(io_path(win.canonical(p)).read_bytes(),b'public')
        self.assertEqual(win.canonical(io_path(p)),win.canonical(p))
        for value in ('\\\\server\\share\\x','\\\\?\\GLOBALROOT\\Device\\x','\\\\.\\pipe\\x','\\\\?\\UNC\\server\\share\\x'):
            with self.assertRaises(ValueError):win.canonical(value)
    def test_02_deep_journal_publication_abort_cleanup(self):
        raw=lambda p:str(win.canonical(p))
        with RecoveryStore(raw(self.deep/'state'),[raw(self.out)]) as store:
            target=self.out/'destination'
            with store.attempt() as attempt:
                with attempt.staged_output(raw(target)) as writer:writer.write(b'complete')
                with self.assertRaises(FileExistsError):
                    with attempt.staged_output(raw(target)):pass
                with self.assertRaises(RuntimeError):
                    with attempt.staged_output(raw(target),overwrite=True) as writer:
                        writer.write(b'partial');raise RuntimeError('interrupted')
            self.assertEqual(target.read_bytes(),b'complete')
            _,_,orphan=seed(store);unknown=self.out/'.coldsteel-journal-unknown.tmp';unknown.write_bytes(b'keep')
            result=store.reap();self.assertEqual(result[0]['artifacts'][0]['result'],'removed')
            self.assertFalse(io_path(orphan).exists());self.assertEqual(unknown.read_bytes(),b'keep');self.assertEqual(store.reap(),[])
    def _files(self,backend):
        raw=lambda p:str(win.canonical(p));key=fixture(b'longpath-public-key',32)
        source=self.deep/'source';source.write_bytes(fixture(b'longpath-public-data',8192))
        encrypted=self.out/'encrypted';restored=self.out/'restored';restored.write_bytes(b'old destination')
        with RecoveryStore(raw(self.deep/'state'),[raw(self.out)]) as store,store.attempt() as attempt:
            encrypt_file(raw(source),raw(encrypted),key,backend=backend,journal=attempt)
            with self.assertRaises(InvalidCiphertext):decrypt_file(raw(encrypted),raw(restored),bytes(32),overwrite=True,backend=backend,journal=attempt)
            self.assertEqual(restored.read_bytes(),b'old destination')
            decrypt_file(raw(encrypted),raw(restored),key,overwrite=True,backend=backend,journal=attempt)
            self.assertEqual(restored.read_bytes(),source.read_bytes())
            damaged=self.out/'damaged';blob=bytearray(encrypted.read_bytes());blob[-1]^=1;damaged.write_bytes(blob)
            with self.assertRaises(InvalidCiphertext):decrypt_file(raw(damaged),raw(restored),key,overwrite=True,backend=backend,journal=attempt)
            self.assertEqual(restored.read_bytes(),source.read_bytes())
    def test_03_native_long_file_names(self):self._files('native')
    def test_04_gpu_long_file_names(self):self._files('gpu')
    def test_05_existing_physical_ancestor(self):
        candidate=Path(os.environ.get('SystemDrive','C:')+'\\Users\\All Users')
        if not io_path(candidate).is_junction():self.skipTest('Read-only system junction unavailable')
        with self.assertRaises(ValueError):
            with win.directory_chain(candidate):pass
        Paths.physical_junction='Existing physical system junction refused as ancestor (read-only); orphan substitution is tested separately'
    def test_06_open_roots_and_ancestors_are_pinned(self):
        with RecoveryStore(self.deep/'state',[self.out]):
            for path in (self.out,self.deep/'state',self.deep):
                with self.assertRaises(OSError):path.rename(path.with_name(path.name+'-moved'))
                self.assertTrue(path.is_dir())

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',type=Path,required=True);parser.add_argument('--work-dir',type=Path,required=True)
    args=parser.parse_args()
    if args.report.exists():raise FileExistsError(args.report)
    Paths.work=args.work_dir;start=time.perf_counter()
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Paths))
    j=dict(passed=result.wasSuccessful(),tests_run=result.testsRun,errors=len(result.errors),failures=len(result.failures),skipped=len(result.skipped),
        elapsed_seconds=time.perf_counter()-start,recorded_at_utc=datetime.now(timezone.utc).isoformat(),**metadata(),
        physical_ancestor_case=Paths.physical_junction,physical_orphan_substitution_validated=False,
        benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (Path(__file__),Path(__file__).with_name('performance_support.py'),Path(__file__).with_name('windows_junction.py'),Path(__file__).with_name('test_journal_guards.py'))},
        public_fixtures_only=True)
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('x',encoding='utf-8',newline='\n') as stream:json.dump(j,stream,indent=2);stream.write('\n')
    return 0 if j['passed'] else 1
if __name__=='__main__':raise SystemExit(main())
