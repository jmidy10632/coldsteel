# SPDX-License-Identifier: Apache-2.0
"""Strict physical-junction suite: fixture denial is a failure, never a pass."""
from pathlib import Path
from datetime import datetime,timezone
import argparse,hashlib,json,sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from coldsteel_ufn import journal_windows as win
from coldsteel_ufn.journal import RecoveryStore,PREFIX
from windows_junction import create_junction,remove_junction
import tempfile,uuid

class Junctions(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='junction-',dir=win.io_path(self.work))
        self.base=win.io_path(self.temporary.name)
        self.target=self.base/'target';self.target.mkdir();self.sentinel=self.target/'sentinel';self.sentinel.write_bytes(b'preserve target')
        self.links=[]
    def tearDown(self):
        for link in reversed(self.links):
            if link.is_junction():remove_junction(link)
        self.assertEqual(self.sentinel.read_bytes(),b'preserve target')
        self.temporary.cleanup()
    def link(self,path):
        create_junction(path,self.target);self.links.append(win.io_path(path));self.assertTrue(win.io_path(path).is_junction());return path
    def test_01_registered_stage_replaced_by_junction(self):
        out=self.base/'out';out.mkdir()
        with RecoveryStore(self.base/'state',[out]) as store:
            attempt=uuid.uuid4().hex;artifact=uuid.uuid4().hex;name=PREFIX+attempt+'-'+artifact+'.tmp'
            with win.create_file(store.state/('lease-'+attempt)) as writer:lease=win.regular(win.file_handle(writer))
            with win.create_file(out/name) as writer:identity=win.regular(win.file_handle(writer))
            (out/name).unlink();link=self.link(out/name)
            with store.transaction():
                store._db.execute('INSERT INTO attempts VALUES (?,?,?,?)',(attempt,uuid.uuid4().hex,json.dumps(lease),'active'))
                store._db.execute('INSERT INTO artifacts VALUES (?,?,?,?,?,?,?)',(artifact,attempt,0,name,'final',json.dumps(identity),'writing'))
            report=store.reap()[0];self.assertEqual(report['state'],'blocked')
            self.assertIn(report['artifacts'][0]['result'],('unsafe-object','busy-or-denied'))
            self.assertTrue(win.io_path(link).is_junction());self.assertEqual(self.sentinel.read_bytes(),b'preserve target')
    def test_02_output_root_junction_refused(self):
        link=self.link(self.base/'out')
        with self.assertRaises(ValueError):RecoveryStore(self.base/'state',[link])
    def test_03_state_junction_refused(self):
        out=self.base/'out';out.mkdir();link=self.link(self.base/'state')
        with self.assertRaises(ValueError):RecoveryStore(link,[out])
        self.assertFalse((self.target/'transfers.sqlite3').exists())
    def test_04_open_root_cannot_be_renamed(self):
        out=self.base/'out';out.mkdir();link=self.link(self.base/'other')
        with RecoveryStore(self.base/'state',[out]):
            with self.assertRaises(OSError):out.rename(self.base/'moved')
            self.assertTrue(win.io_path(link).is_junction());self.assertTrue(out.is_dir())

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work-dir',type=Path,required=True);parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args();work=win.io_path(args.work_dir);repo=win.canonical(Path(__file__).resolve().parents[3])
    if win.canonical(work).is_relative_to(repo):raise ValueError('Use an external fixture directory')
    if args.report.exists():raise FileExistsError(args.report)
    work.mkdir(parents=True,exist_ok=True);Junctions.work=work
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Junctions))
    files=[Path(__file__),Path(__file__).with_name('windows_junction.py'),*sorted((Path(__file__).resolve().parents[1]/'coldsteel_ufn').glob('journal*.py'))]
    report=dict(passed=result.wasSuccessful(),physical_orphan_substitution_validated=result.wasSuccessful(),tests_run=result.testsRun,
        failures=len(result.failures),errors=len(result.errors),skipped=len(result.skipped),recorded_at_utc=datetime.now(timezone.utc).isoformat(),
        source_sha256={p.relative_to(Path(__file__).resolve().parents[1]).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
        reason_if_blocked='Fixture creation or a test failed; inspect captured stderr. No physical pass is inferred from injected checks.')
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('x',encoding='utf-8') as stream:json.dump(report,stream,indent=2);stream.write('\n')
    return 0 if report['passed'] else 1
if __name__=='__main__':raise SystemExit(main())
