# SPDX-License-Identifier: Apache-2.0
"""Refusal, ownership and concurrent cleanup checks for registered staging."""
from pathlib import Path
from datetime import datetime,timezone
import argparse,ctypes as c,json,shutil,subprocess,sys,time,unittest,uuid
from unittest.mock import patch
from performance_support import REFERENCE,fixture,metadata,sha,work_area
from coldsteel_ufn.journal import RecoveryStore,PREFIX
from coldsteel_ufn import journal_windows as win
from test_parent_crash_recovery import child_environment


def seed(store,state='writing',bound=True):
    attempt=uuid.uuid4().hex;artifact=uuid.uuid4().hex;temporary=PREFIX+attempt+'-'+artifact+'.tmp'
    with win.create_file(store.state/('lease-'+attempt)) as writer:lease=win.regular(win.file_handle(writer))
    path=store.roots[0]/temporary
    with win.create_file(path) as writer:
        writer.write(b'orphan payload' if bound else b'');writer.flush();identity=win.regular(win.file_handle(writer))
    with store.transaction():
        store._db.execute('INSERT INTO attempts VALUES (?,?,?,?)',(attempt,uuid.uuid4().hex,json.dumps(lease),'active'))
        store._db.execute('INSERT INTO artifacts VALUES (?,?,?,?,?,?,?)',(artifact,attempt,0,temporary,'published',json.dumps(identity) if bound else None,state))
    return attempt,artifact,win.io_path(path)


class Guards(unittest.TestCase):
    junction_result=None
    def setUp(self):
        self.area=work_area(self.work);self.base=self.area.__enter__();self.out=self.base/'out';self.out.mkdir()
        self.store=RecoveryStore(self.base/'state',[self.out])
    def tearDown(self):self.store.close();self.area.__exit__(None,None,None)
    def test_01_commit_abort_and_no_overwrite(self):
        target=self.out/'final';target.write_bytes(b'previous')
        with self.store.attempt() as attempt:
            with self.assertRaises(FileExistsError):
                with attempt.staged_output(target):pass
            with attempt.staged_output(target,overwrite=True) as writer:writer.write(b'authenticated result')
        self.assertEqual(target.read_bytes(),b'authenticated result')
        with self.assertRaises(OSError):
            with self.store.attempt() as attempt:
                with attempt.staged_output(target,overwrite=True) as writer:
                    writer.write(b'partial');raise OSError('handled failure')
        self.assertEqual(target.read_bytes(),b'authenticated result');self.assertEqual(self.store.reap(),[])
    def test_02_live_lease_and_unknown_files(self):
        unknown=self.out/(PREFIX+'unregistered.tmp');unknown.write_bytes(b'unknown')
        with self.store.attempt() as attempt:
            with attempt.staged_output(self.out/'target') as writer:
                writer.write(b'live')
                with RecoveryStore(self.base/'state',[self.out]) as observer:self.assertEqual(observer.reap()[0]['state'],'active-or-busy')
        self.assertEqual(unknown.read_bytes(),b'unknown')
    def test_03_changed_file_identity_is_retained(self):
        _,_,path=seed(self.store);retained=self.out/'retained-original';path.rename(retained);path.write_bytes(b'replacement')
        result=self.store.reap()[0];self.assertEqual(result['state'],'blocked');self.assertEqual(result['artifacts'][0]['result'],'identity-mismatch')
        self.assertEqual(path.read_bytes(),b'replacement');self.assertEqual(retained.read_bytes(),b'orphan payload')
    def test_04_invalid_record_and_root_configuration(self):
        _,artifact,path=seed(self.store);outside=self.base/'outside';outside.write_bytes(b'keep')
        with self.store.transaction():self.store._db.execute('UPDATE artifacts SET temporary=? WHERE id=?',('../outside',artifact))
        self.assertEqual(self.store.reap()[0]['artifacts'][0]['result'],'invalid-record')
        self.assertEqual(outside.read_bytes(),b'keep');self.assertEqual(path.read_bytes(),b'orphan payload')
        other=self.base/'other';other.mkdir()
        with self.assertRaises(ValueError):RecoveryStore(self.base/'state',[other])
        with self.store.attempt() as attempt:
            with self.assertRaises(ValueError):
                with attempt.staged_output(outside):pass
    def test_05_unbound_file_and_lease_identity_are_retained(self):
        ident,_,path=seed(self.store,bound=False)
        self.assertEqual(self.store.reap()[0]['artifacts'][0]['result'],'identity-mismatch');self.assertTrue(path.exists())
        with self.store.transaction():self.store._db.execute('UPDATE attempts SET lease_identity=? WHERE id=?',(json.dumps([0]*5),ident))
        self.assertEqual(self.store.reap()[0]['state'],'lease-identity-mismatch');self.assertTrue(path.exists())
    def test_06_reparse_guards_and_real_junction(self):
        _,_,path=seed(self.store)
        original=win.information
        def reparse(handle):
            info=original(handle);info.attributes|=win.REPARSE;raise ValueError('Injected reparse flag')
        with patch.object(win,'information',reparse):self.assertEqual(win.remove_registered(path,[0]*5),'unsafe-object')
        retained=self.out/'retained';path.rename(retained)
        target=self.base/'junction-target';target.mkdir();(target/'sentinel').write_bytes(b'keep target')
        script=self.base/'junction.ps1'
        script.write_text("param([string]$LinkPath,[string]$TargetPath)\n$ErrorActionPreference='Stop'\nNew-Item -ItemType Junction -Path $LinkPath -Target $TargetPath | Out-Null\n",encoding='utf-8')
        shell=shutil.which('pwsh') or shutil.which('powershell')
        if shell:
            result=subprocess.run([shell,'-NoProfile','-File',str(script),'-LinkPath',str(path),'-TargetPath',str(target)],capture_output=True,text=True,timeout=15,creationflags=subprocess.CREATE_NO_WINDOW)
            if result.returncode==0:
                outcome=self.store.reap()[0]['artifacts'][0]['result'];self.assertNotEqual(outcome,'removed')
                self.assertEqual((target/'sentinel').read_bytes(),b'keep target');Guards.junction_result='real junction rejected'
            else:Guards.junction_result='junction creation unavailable; native reparse refusal branch tested'
        else:Guards.junction_result='PowerShell unavailable; native reparse refusal branch tested'
    def test_07_uncertain_publication_preserves_destination(self):
        _,_,path=seed(self.store,state='publish-pending');target=self.out/'published';path.rename(target)
        result=self.store.reap()[0];self.assertEqual(result['artifacts'][0]['result'],'publication-uncertain')
        self.assertEqual(target.read_bytes(),b'orphan payload');self.assertEqual(self.store.reap(),[])
    def test_08_concurrent_reapers_unlink_once(self):
        _,_,path=seed(self.store)
        command=[sys._base_executable,'-B',str(REFERENCE/'recovery.py'),'reap','--state-dir',str(self.base/'state'),'--output-root',str(self.out)]
        children=[subprocess.Popen(command,env=child_environment(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,creationflags=subprocess.CREATE_NO_WINDOW) for _ in range(2)]
        reports=[]
        try:
            for child in children:
                stdout,stderr=child.communicate(timeout=15);self.assertEqual(child.returncode,0,stderr);reports.append(json.loads(stdout))
        finally:
            for child in children:
                if child.poll() is None:child.kill();child.wait(timeout=5)
        removed=sum(item['result']=='removed' for report in reports for attempt in report['attempts'] for item in attempt['artifacts'])
        self.assertEqual(removed,1);self.assertFalse(path.exists());self.assertEqual(self.store.reap(),[])


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',type=Path,required=True);parser.add_argument('--work-dir',type=Path,required=True)
    args=parser.parse_args()
    if args.report.exists():raise FileExistsError(args.report)
    Guards.work=args.work_dir;start=time.perf_counter();result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Guards))
    j=dict(passed=result.wasSuccessful(),tests_run=result.testsRun,errors=len(result.errors),failures=len(result.failures),elapsed_seconds=time.perf_counter()-start,
        recorded_at_utc=datetime.now(timezone.utc).isoformat(),**metadata(),physical_junction_case=Guards.junction_result,
        benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (Path(__file__),Path(__file__).with_name('performance_support.py'),Path(__file__).with_name('test_parent_crash_recovery.py'),Path(__file__).with_name('crash_recovery_worker.py'))},
        public_fixtures_only=True,cryptanalysis_performed=False)
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('x',encoding='utf-8',newline='\n') as out:json.dump(j,out,indent=2);out.write('\n')
    return 0 if j['passed'] else 1

if __name__=='__main__':raise SystemExit(main())
