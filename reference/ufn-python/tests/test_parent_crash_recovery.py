# SPDX-License-Identifier: Apache-2.0
"""Kill real CPU/GPU parent processes and recover only registered orphan staging."""
from pathlib import Path
from datetime import datetime,timezone
import argparse,ctypes as c,json,os,subprocess,sys,time,uuid
from ctypes import wintypes as w
from performance_support import REFERENCE,REPO,Evidence,fixture,metadata,sha,work_area,verify_runtime
from coldsteel_ufn.journal import RecoveryStore
from coldsteel_ufn import journal_windows as win
from crash_recovery_worker import process_birth
from coldsteel_privacy.demo import fixture_credentials
import Crypto

POINTS=('inner-write','outer-write','tls-receive','obfs4-receive','plaintext-write','pre-publish','post-publish')
BACKENDS=('native-parallel','gpu-parallel')
win.k.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD];win.k.OpenProcess.restype=w.HANDLE
win.k.WaitForSingleObject.argtypes=[w.HANDLE,w.DWORD];win.k.WaitForSingleObject.restype=w.DWORD

def worker_command(args,folder,backend,point,slot,transfer_id,report):
    # Use the base interpreter with the existing venv's site directory. A
    # Windows venv redirector could otherwise obscure which parent is killed.
    return [sys._base_executable,'-B',str(Path(__file__).with_name('crash_recovery_worker.py')),
        '--folder',str(folder),'--profiles',str(args.profiles.resolve()),'--helper',str(args.helper.resolve()),
        '--ready',str(folder/'ready.json'),'--report',str(report),'--backend',backend,'--point',point,
        '--slot',str(slot),'--transfer-id',transfer_id]

def child_environment():
    env=dict(os.environ);env['PYTHONPATH']=str(Path(Crypto.__file__).resolve().parent.parent)
    env['PYTHONDONTWRITEBYTECODE']='1';return env

def run_case(args,base,backend,point,index,evidence):
    with work_area(base) as folder:
        out=folder/'out';out.mkdir();(folder/'source').write_bytes(fixture(b'parent-crash-public-source',1048576))
        fixture_credentials(folder/'identities')
        sentinel=b'preserve final destination';(out/'restored').write_bytes(sentinel)
        unknown=out/'.coldsteel-unknown.tmp';unknown.write_bytes(b'never registered')
        transfer_id=uuid.uuid4().hex;slot=index%2;ready=folder/'ready.json';result=folder/'worker.json'
        command=worker_command(args,folder,backend,point,slot,transfer_id,result)
        process=subprocess.Popen(command,env=child_environment(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,creationflags=subprocess.CREATE_NO_WINDOW)
        handles=[];started=time.perf_counter()
        try:
            deadline=time.monotonic()+45
            while not ready.exists() and process.poll() is None and time.monotonic()<deadline:time.sleep(0.025)
            if not ready.exists():
                if process.poll() is None:process.kill()
                stdout,stderr=process.communicate(timeout=5)
                raise AssertionError('Worker did not reach the requested crash checkpoint: '+stderr[-3000:])
            checkpoint=json.loads(ready.read_text(encoding='utf-8'))
            assert checkpoint['pid']==process.pid and checkpoint['point']==point and process.poll() is None
            for helper in checkpoint['helpers']:
                handle=win.check(win.k.OpenProcess(0x101000,False,helper['pid']))
                handles.append(handle);assert process_birth(handle)==helper['birth']
            before=set(path.name for path in out.iterdir())
            with RecoveryStore(folder/'state',[out]) as observer:
                live=observer.reap();assert any(row['attempt']==checkpoint['attempt'] and row['state']=='active-or-busy' for row in live)
            assert set(path.name for path in out.iterdir())==before
            process.kill();stdout,stderr=process.communicate(timeout=8)
            assert process.returncode!=0 and not result.exists()
            assert all(win.k.WaitForSingleObject(handle,5000)==0 for handle in handles), 'A helper survived parent death'
            expected=(folder/'source').read_bytes() if point=='post-publish' else sentinel
            assert (out/'restored').read_bytes()==expected
            staged=[path.name for path in out.glob('.coldsteel-journal-*.tmp')]
            with RecoveryStore(folder/'state',[out]) as recovered:
                reaped=recovered.reap();again=recovered.reap();status=recovered.inspect()
            match=next(row for row in reaped if row['attempt']==checkpoint['attempt'])
            assert match['state']=='recovered' and not again
            assert not list(out.glob('.coldsteel-journal-*.tmp'))
            assert unknown.read_bytes()==b'never registered' and (out/'restored').read_bytes()==expected
            outcomes=[row['result'] for row in match['artifacts']]
            if point=='post-publish':assert 'publication-uncertain' in outcomes
            else:assert staged and 'removed' in outcomes
            retry=folder/'retry.json'
            command2=worker_command(args,folder,backend,'none',1-slot,transfer_id,retry)
            completed=subprocess.run(command2,env=child_environment(),capture_output=True,text=True,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
            assert completed.returncode==0,completed.stderr
            report=json.loads(retry.read_text(encoding='utf-8'))
            assert report['passed'] and report['wrong_key_rejected'] and report['helpers_closed']
            assert (out/'restored').read_bytes()==(folder/'source').read_bytes()
            assert unknown.read_bytes()==b'never registered' and not list(out.glob('.coldsteel-journal-*.tmp'))
            for q in report['stats'].values():
                assert q['active_jobs']==0 and not q['cpu_fallback']
                if q['backend']=='gpu-parallel':assert q['gpu_requests_pending']==0 and q['worker_sessions_created']==q['worker_sessions_closed']
            return dict(passed=True,backend=backend,point=point,actual_parent_pid=process.pid,actual_exit_code=process.returncode,
                abnormal_termination=True,live_attempt_protected=True,helpers_observed=len(handles),helpers_exited=True,
                unregistered_file_preserved=True,final_destination_preserved_on_cleanup=True,orphan_outcomes=outcomes,
                cleanup_idempotent=True,authenticated_retry_passed=True,retry_uses_other_key=True,wrong_key_rejected=True,
                same_transfer_id=True,new_attempt_id=report['attempt']!=checkpoint['attempt'],elapsed_seconds=time.perf_counter()-started)
        finally:
            if process.poll() is None:process.kill();process.wait(timeout=5)
            for handle in handles:win.close(handle)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for field in ('profiles','helper','work-dir','report'):parser.add_argument('--'+field,type=Path,required=True)
    parser.add_argument('--points',nargs='+',choices=POINTS,default=list(POINTS))
    parser.add_argument('--backends',nargs='+',choices=BACKENDS,default=list(BACKENDS))
    args=parser.parse_args();profile=json.loads(args.profiles.read_text(encoding='utf-8'));verify_runtime(profile['host']['runtime_source_sha256'])
    if len(set(args.points))!=len(args.points) or len(set(args.backends))!=len(args.backends):raise ValueError('Duplicate matrix entry')
    record=dict(passed=False,recorded_at_utc=datetime.now(timezone.utc).isoformat(),**metadata(),
        profile_sha256=sha(args.profiles),cases=[],method=dict(points=args.points,backends=args.backends,payload_bytes=1048576,
        actual_parent_termination=True,base_interpreter_without_redirector=True,whole_object_retry=True,power_loss_tested=False,
        public_fixtures_only=True,public_network_used=False,cryptanalysis_performed=False))
    evidence=Evidence(args.report,record)
    try:
        with work_area(args.work_dir) as base:
            for backend in args.backends:
                for point in args.points:
                    evidence.set_phase(backend+': crash/reap/restart '+point)
                    row=run_case(args,base,backend,point,len(record['cases']),evidence)
                    record['cases'].append(row);evidence.checkpoint();evidence.emit('crash_case_complete',backend=backend,point=point)
        record.update(passed=True,ephemeral_credentials_removed=True,
            benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (Path(__file__),Path(__file__).with_name('crash_recovery_worker.py'),Path(__file__).with_name('performance_support.py'),Path(__file__).with_name('sustain_gpu_parallel.py'))},
            privacy_source_sha256={p.relative_to(REPO/'obfuscation/python').as_posix():sha(p) for p in sorted((REPO/'obfuscation/python/coldsteel_privacy').glob('*.py'))})
        evidence.emit('parent_crash_matrix_complete',cases=len(record['cases']))
    except BaseException as error:record['error']=dict(type=type(error).__name__,detail=str(error));raise
    finally:evidence.finish()

if __name__=='__main__':main()
