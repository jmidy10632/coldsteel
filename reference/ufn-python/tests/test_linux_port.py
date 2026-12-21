# SPDX-License-Identifier: Apache-2.0
"""Linux native correctness and private-ext4 lifecycle/interoperability checks."""
from pathlib import Path
from datetime import datetime,timezone
from unittest.mock import patch
import argparse,hashlib,json,os,select,shutil,subprocess,sys,tempfile,time,traceback,unittest,uuid
REFERENCE=Path(__file__).resolve().parents[1];REPO=REFERENCE.parents[1]
sys.path[:0]=[str(REFERENCE),str(REPO/'obfuscation/python')]
from coldsteel_ufn import COLDSTEELUFN,ParallelNative,InvalidCiphertext,storage
from coldsteel_ufn.native import NativeCipher,NativeError
from coldsteel_ufn.modes import _CMAC
from coldsteel_ufn.journal import RecoveryStore,PREFIX
from coldsteel_ufn import linux_fs as fs
from coldsteel_privacy.demo import fixture_credentials
from linux_crash_worker import POINTS,KEYS,process_birth

def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def seed(store,bound=True,state='writing'):
    attempt=uuid.uuid4().hex;artifact=uuid.uuid4().hex;temporary=PREFIX+attempt+'-'+artifact+'.tmp';quarantine='.coldsteel-reap-'+attempt+'-'+artifact+'.tmp'
    fd=store._state.open('lease-'+attempt,os.O_RDWR|os.O_CREAT|os.O_EXCL)
    try:lease=fs.regular(fd)
    finally:os.close(fd)
    fd=store._roots[0].open(temporary,os.O_RDWR|os.O_CREAT|os.O_EXCL)
    try:identity=fs.regular(fd);os.write(fd,b'public orphan');os.fsync(fd)
    finally:os.close(fd)
    with store.transaction():
        store._db.execute('INSERT INTO attempts VALUES (?,?,?,?)',(attempt,uuid.uuid4().hex,json.dumps(lease),'active'))
        store._db.execute('INSERT INTO artifacts VALUES (?,?,?,?,?,?,?,?)',(artifact,attempt,0,temporary,'published',json.dumps(identity) if bound else None,state,quarantine))
    return attempt,artifact,store.roots[0]/temporary,quarantine

class LinuxTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='unit-',dir=self.work);self.base=Path(self.temporary.name)
        self.out=self.base/'out';self.out.mkdir(mode=0o700);self.store=RecoveryStore(self.base/'state',[self.out])
    def tearDown(self):self.store.close();self.temporary.cleanup()
    def test_01_native_vectors_and_cmac(self):
        rows=json.loads((REFERENCE/'tests/vectors.json').read_text())['block_vectors']
        for row in rows:
            key=bytes.fromhex(row['key_hex']);p=bytes.fromhex(row['plaintext_hex']);expected=bytes.fromhex(row['ciphertext_hex'])
            with NativeCipher(key) as native:
                self.assertEqual(native.encrypt_block(p),expected);self.assertEqual(native.decrypt_block(expected),p)
                ref=COLDSTEELUFN(key)
                for n in (0,1,15,16,17,65):self.assertEqual(native.cmac_digest(bytes(range(n))),_CMAC(ref.encrypt_block).digest(bytes(range(n))))
    def test_02_historical_windows_storage_vectors(self):
        vectors=json.loads((REFERENCE/'tests/storage-vectors-v0.2.json').read_text());key=bytes.fromhex(vectors['key_hex'])
        source=self.base/'legacy.cs';source.write_bytes(bytes.fromhex(vectors['file']['ciphertext_hex']))
        with self.store.attempt() as attempt:storage.decrypt_file(source,self.out/'plain',key,backend='native',journal=attempt)
        self.assertEqual(sha(self.out/'plain'),vectors['file']['plaintext_sha256'])
        for row in vectors['sectors']:
            data=storage.open_sector(key,bytes.fromhex(vectors['volume_hex']),row['lba'],row['generation'],bytes.fromhex(row['record_hex']),backend='native')
            self.assertEqual(hashlib.sha256(data).hexdigest(),row['plaintext_sha256'])
    def test_03_private_modes_symlink_roots(self):
        bad=self.base/'public';bad.mkdir(mode=0o755);bad.chmod(0o755)
        with self.assertRaises(ValueError):RecoveryStore(self.base/'another-state',[bad])
        link=self.base/'link';link.symlink_to(self.out,target_is_directory=True)
        with self.assertRaises((OSError,ValueError)):RecoveryStore(self.base/'link-state',[link])
        state_link=self.base/'state-link';state_link.symlink_to(self.out,target_is_directory=True)
        with self.assertRaises((OSError,ValueError)):RecoveryStore(state_link,[self.out])
        self.assertFalse((self.out/'transfers.sqlite3').exists())
    def test_04_commit_abort_and_live_lease(self):
        target=self.out/'final';target.write_bytes(b'previous')
        with self.store.attempt() as attempt:
            with self.assertRaises(FileExistsError):
                with attempt.staged_output(target):pass
            with attempt.staged_output(target,True) as writer:
                writer.write(b'complete')
                with RecoveryStore(self.base/'state',[self.out]) as other:self.assertEqual(other.reap()[0]['state'],'active-or-busy')
            with self.assertRaises(RuntimeError):
                with attempt.staged_output(target,True) as writer:writer.write(b'partial');raise RuntimeError('handled')
        self.assertEqual(target.read_bytes(),b'complete');self.assertEqual(self.store.reap(),[])
    def test_05_matching_orphan_and_unknown_preservation(self):
        _,_,path,_=seed(self.store);unknown=self.out/'.coldsteel-journal-unknown.tmp';unknown.write_bytes(b'keep')
        self.assertEqual(self.store.reap()[0]['artifacts'][0]['result'],'removed');self.assertFalse(path.exists());self.assertEqual(unknown.read_bytes(),b'keep');self.assertEqual(self.store.reap(),[])
    def test_06_changed_identity_symlink_and_hardlink(self):
        _,_,path,_=seed(self.store);retained=self.out/'old';path.rename(retained);path.write_bytes(b'replacement')
        self.assertEqual(self.store.reap()[0]['artifacts'][0]['result'],'identity-mismatch');self.assertEqual(path.read_bytes(),b'replacement')
        path.unlink();path.symlink_to(retained)
        self.assertNotEqual(self.store.reap()[0]['artifacts'][0]['result'],'removed');self.assertEqual(retained.read_bytes(),b'public orphan')
        path.unlink();os.link(retained,path)
        self.assertNotEqual(self.store.reap()[0]['artifacts'][0]['result'],'removed');self.assertEqual(retained.read_bytes(),b'public orphan')
    def test_07_malformed_and_unbound_candidates(self):
        _,artifact,path,_=seed(self.store,bound=False)
        self.assertEqual(self.store.reap()[0]['artifacts'][0]['result'],'identity-mismatch');self.assertTrue(path.exists())
        with self.store.transaction():self.store._db.execute('UPDATE artifacts SET temporary=? WHERE id=?',('../outside',artifact))
        self.assertEqual(self.store.reap()[0]['artifacts'][0]['result'],'invalid-record');self.assertTrue(path.exists())
    def test_08_renamed_root_refuses_redirection(self):
        moved=self.base/'moved';self.out.rename(moved);self.out.mkdir(mode=0o700);sentinel=self.out/'sentinel';sentinel.write_bytes(b'keep')
        try:
            with self.assertRaises((OSError,ValueError)):self.store.reap()
            self.assertEqual(sentinel.read_bytes(),b'keep');self.assertEqual(list(moved.iterdir()),[])
        finally:sentinel.unlink();self.out.rmdir();moved.rename(self.out)
    def test_09_concurrent_reapers_and_uncertain_publication(self):
        _,_,path,_=seed(self.store)
        command=[sys.executable,'-B',str(REFERENCE/'recovery.py'),'reap','--state-dir',str(self.base/'state'),'--output-root',str(self.out)]
        children=[subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for _ in range(2)]
        results=[]
        for child in children:
            stdout,stderr=child.communicate(timeout=15);self.assertEqual(child.returncode,0,stderr);results.append(json.loads(stdout))
        self.assertEqual(sum(x['result']=='removed' for report in results for row in report['attempts'] for x in row['artifacts']),1)
        _,_,path,_=seed(self.store,state='publish-pending');path.rename(self.out/'published')
        self.assertEqual(self.store.reap()[0]['artifacts'][0]['result'],'publication-uncertain');self.assertEqual((self.out/'published').read_bytes(),b'public orphan')
    def test_10_quarantine_restart_and_replacement(self):
        _,_,path,q=seed(self.store);path.rename(self.out/q)
        self.assertEqual(self.store.reap()[0]['artifacts'][0]['result'],'removed')
        _,_,path,q=seed(self.store);original=fs.rename
        def replacing(sfd,source,dfd,destination,overwrite=False):
            path.rename(self.out/'retained');path.write_bytes(b'new object');return original(sfd,source,dfd,destination,overwrite)
        with patch.object(fs,'rename',replacing):result=self.store.reap()[0]
        self.assertEqual(result['artifacts'][0]['result'],'quarantine-identity-mismatch');self.assertEqual((self.out/q).read_bytes(),b'new object');self.assertEqual((self.out/'retained').read_bytes(),b'public orphan')
    def test_11_parallel_key_isolation_and_late_failure(self):
        source=self.base/'source';data=bytes(range(256))*32;source.write_bytes(data)
        with ParallelNative(workers=2,max_in_flight=4) as engine,self.store.attempt() as attempt:
            storage.encrypt_file(source,self.out/'cipher',KEYS[0],backend=engine,journal=attempt)
            target=self.out/'plain';target.write_bytes(b'preserve')
            with self.assertRaises(InvalidCiphertext):storage.decrypt_file(self.out/'cipher',target,KEYS[1],overwrite=True,backend=engine,journal=attempt)
            self.assertEqual(target.read_bytes(),b'preserve')
            broken=self.out/'broken';blob=bytearray((self.out/'cipher').read_bytes());blob[-1]^=1;broken.write_bytes(blob)
            with self.assertRaises(InvalidCiphertext):storage.decrypt_file(broken,target,KEYS[0],overwrite=True,backend=engine,journal=attempt)
            self.assertEqual(target.read_bytes(),b'preserve')
            storage.decrypt_file(self.out/'cipher',target,KEYS[0],overwrite=True,backend=engine,journal=attempt);self.assertEqual(target.read_bytes(),data)
            self.assertEqual(engine.stats['active_jobs'],0);self.assertFalse(engine.stats['cpu_fallback'])
    def test_12_deep_unicode_and_native_loader_refusal(self):
        deep=self.base/('unicode-'+chr(0x96ea)+'a'*65)/('b'*75)/('c'*75);deep.mkdir(parents=True,mode=0o700)
        out=deep/'out';out.mkdir(mode=0o700)
        with RecoveryStore(deep/'state',[out]) as store,store.attempt() as attempt:
            with attempt.staged_output(out/'published') as writer:writer.write(b'deep complete')
        self.assertGreater(len(str(out)),300);self.assertEqual((out/'published').read_bytes(),b'deep complete')
        native=REFERENCE/'native/bin/libcoldsteel_native.so';copy=self.base/'copy.so';shutil.copyfile(native,copy)
        record=json.loads(native.with_suffix('.build.json').read_text());record['binary_sha256']='0'*64;copy.with_suffix('.build.json').write_text(json.dumps(record))
        with self.assertRaises(NativeError):NativeCipher(KEYS[0],library=copy)

def worker_command(folder,args,workers,point,slot,transfer,report):
    return [sys.executable,'-B',str(Path(__file__).with_name('linux_crash_worker.py')),'--folder',str(folder),'--helper',str(args.helper),'--helper-sha256',args.helper_sha256,'--ready',str(folder/'ready.json'),'--report',str(report),'--workers',str(workers),'--point',point,'--slot',str(slot),'--transfer-id',transfer]
def crash_case(base,args,workers,point,index):
    with tempfile.TemporaryDirectory(prefix='crash-',dir=base) as temporary:
        folder=Path(temporary);out=folder/'out';out.mkdir(mode=0o700);(folder/'source').write_bytes(bytes(range(256))*4096)
        fixture_credentials(folder/'identities');sentinel=b'preserve destination';(out/'restored').write_bytes(sentinel);unknown=out/'.unknown';unknown.write_bytes(b'keep')
        transfer=uuid.uuid4().hex;slot=index%2;ready=folder/'ready.json';report=folder/'worker.json'
        process=subprocess.Popen(worker_command(folder,args,workers,point,slot,transfer,report),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        handles=[];started=time.perf_counter()
        try:
            deadline=time.monotonic()+60
            while not ready.exists() and process.poll() is None and time.monotonic()<deadline:time.sleep(0.025)
            if not ready.exists():
                if process.poll() is None:process.kill()
                stdout,stderr=process.communicate(timeout=10);raise AssertionError('Checkpoint not reached: '+stderr[-3500:])
            checkpoint=json.loads(ready.read_text());assert checkpoint['pid']==process.pid and process.poll() is None
            for helper in checkpoint['helpers']:
                fd=os.pidfd_open(helper['pid'],0);handles.append(fd);assert process_birth(helper['pid'])==helper['birth']
            before={p.name for p in out.iterdir()}
            with RecoveryStore(folder/'state',[out]) as observer:assert any(row['state']=='active-or-busy' for row in observer.reap())
            assert before=={p.name for p in out.iterdir()}
            process.kill();stdout,stderr=process.communicate(timeout=10);assert process.returncode<0 and not report.exists()
            for fd in handles:
                poll=select.poll();poll.register(fd,select.POLLIN);assert poll.poll(5000),'Helper survived parent death'
            expected=(folder/'source').read_bytes() if point=='post-publish' else sentinel
            assert (out/'restored').read_bytes()==expected
            with RecoveryStore(folder/'state',[out]) as store:reaped=store.reap();again=store.reap()
            assert not again and unknown.read_bytes()==b'keep' and (out/'restored').read_bytes()==expected
            row=next(x for x in reaped if x['attempt']==checkpoint['attempt']);assert row['state']=='recovered'
            outcomes=[x['result'] for x in row['artifacts']]
            assert ('publication-uncertain' if point=='post-publish' else 'removed') in outcomes
            assert not list(out.glob('.coldsteel-journal-*.tmp')) and not list(out.glob('.coldsteel-reap-*.tmp'))
            retry=folder/'retry.json';completed=subprocess.run(worker_command(folder,args,workers,'none',1-slot,transfer,retry),capture_output=True,text=True,timeout=90)
            assert completed.returncode==0,completed.stderr
            value=json.loads(retry.read_text());assert value['passed'] and value['wrong_key_rejected'] and value['helpers_closed'] and value['attempt']!=checkpoint['attempt']
            assert (out/'restored').read_bytes()==(folder/'source').read_bytes() and unknown.read_bytes()==b'keep'
            return dict(passed=True,workers=workers,point=point,actual_exit_code=process.returncode,live_attempt_protected=True,helpers_observed=len(handles),helpers_exited=True,cleanup_idempotent=True,unknown_preserved=True,final_destination_preserved=True,authenticated_retry=True,wrong_key_rejected=True,retry_uses_other_key=True,new_attempt_same_transfer=True,orphan_outcomes=outcomes,elapsed_seconds=time.perf_counter()-started)
        finally:
            if process.poll() is None:process.kill();process.wait(timeout=5)
            for fd in handles:os.close(fd)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('report','work-dir','helper'):parser.add_argument('--'+key,type=Path,required=True)
    parser.add_argument('--helper-sha256',required=True);parser.add_argument('--points',nargs='+',choices=POINTS,default=list(POINTS))
    args=parser.parse_args();os.umask(0o077)
    if args.report.exists():raise FileExistsError(args.report)
    if args.work_dir.resolve().is_relative_to(REPO):raise ValueError('Fixtures must be outside source')
    args.work_dir.mkdir(parents=True,mode=0o700,exist_ok=True);LinuxTests.work=args.work_dir
    j=dict(passed=False,recorded_at_utc=datetime.now(timezone.utc).isoformat(),platform=sys.platform,scope='Linux x86-64, local ext4 private roots; CPU only',cases=[],source_sha256={},gpu_validated=False,power_loss_tested=False,public_network_used=False)
    try:
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(LinuxTests))
        j.update(tests_run=result.testsRun,errors=len(result.errors),failures=len(result.failures),skipped=len(result.skipped));assert result.wasSuccessful()
        for workers in (1,2):
            for point in args.points:
                print('LINUX CRASH workers='+str(workers)+' point='+point,flush=True)
                j['cases'].append(crash_case(args.work_dir,args,workers,point,len(j['cases'])))
        j.update(passed=True,ephemeral_credentials_removed=True,helper_sha256=sha(args.helper))
        with NativeCipher(KEYS[0]) as native:j['native']=native.metadata
    except BaseException as error:j['error']=dict(type=type(error).__name__,detail=str(error),traceback=traceback.format_exc());raise
    finally:
        paths=[*sorted((REFERENCE/'coldsteel_ufn').glob('*.py')),REFERENCE/'native/coldsteel_native.c',REFERENCE/'native/build_native.py',Path(__file__),Path(__file__).with_name('linux_crash_worker.py'),REFERENCE/'tests/vectors.json',REFERENCE/'tests/storage-vectors-v0.2.json',*sorted((REPO/'obfuscation/python/coldsteel_privacy').glob('*.py'))]
        j['source_sha256']={p.relative_to(REPO).as_posix():sha(p) for p in paths}
        args.report.parent.mkdir(parents=True,exist_ok=True)
        with args.report.open('x',encoding='utf-8') as stream:json.dump(j,stream,indent=2);stream.write('\n')
    print(json.dumps(dict(passed=j['passed'],tests_run=j['tests_run'],parent_crashes=len(j['cases']))),flush=True)
if __name__=='__main__':main()
