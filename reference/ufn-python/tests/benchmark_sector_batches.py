# SPDX-License-Identifier: Apache-2.0
"""Complete authenticated small-sector comparison on deterministic public fixtures."""
from contextlib import ExitStack
from datetime import datetime,timezone
from pathlib import Path
import argparse,hashlib,json
from performance_support import KEY,VOLUME,REFERENCE,Evidence,fixture,sha,metadata,measurement,measures,work_area,verify_runtime
from sustain_gpu_parallel import NAMES,session,check_session,cleanup
from coldsteel_ufn import ParallelNative,InvalidCiphertext
from coldsteel_ufn.storage import seal_sectors,open_sectors

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profiles',type=Path,required=True);parser.add_argument('--report',type=Path,required=True);parser.add_argument('--work-dir',type=Path,required=True)
    parser.add_argument('--samples',type=int,choices=range(1,6),default=3);parser.add_argument('--sectors',type=int,default=4096)
    parser.add_argument('--sector-bytes',type=int,choices=(512,4096),default=512);args=parser.parse_args()
    if not 1<=args.sectors<=4096:raise ValueError('Sector count must be in 1..4096')
    profile=json.loads(args.profiles.read_text(encoding='utf-8'));verify_runtime(profile['host']['runtime_source_sha256'])
    report=dict(passed=False,recorded_at_utc=datetime.now(timezone.utc).isoformat(),**metadata(),profile_sha256=sha(args.profiles),
        rows=[],negative_checks=[],startup=[],method=dict(samples=args.samples,sectors=args.sectors,sector_bytes=args.sector_bytes,
        backends=list(NAMES),complete_authentication=True,cyclic_cross_backend_opens=True,session_startup_separate=True,
        public_fixtures_only=True,cryptanalysis_performed=False))
    evidence=Evidence(args.report,report)
    try:
        with work_area(args.work_dir):
            requests=[(i*5,9+i,fixture(f'small-sector-{args.sector_bytes}-{i}'.encode(),args.sector_bytes)) for i in range(args.sectors)]
            plain=[r[2] for r in requests];size=args.sectors*args.sector_bytes
            with ExitStack() as stack:
                engines={}
                for name in NAMES:
                    evidence.set_phase('small-sector startup: '+name)
                    def start():
                        engine=stack.enter_context(session(name,'sectors',profile))
                        warm=engine.workers if isinstance(engine,ParallelNative) else 1
                        seal_sectors(KEY,VOLUME,[(i,0,bytes(512)) for i in range(warm)],backend=engine);return engine
                    timing,engine=measurement(start);engines[name]=engine
                    report['startup'].append(dict(backend=name,measurement=timing))
                for repetition in range(args.samples):
                    order=list(NAMES)
                    if repetition%2:order.reverse()
                    pending={};records={}
                    for name in order:
                        evidence.set_phase(f'{args.sector_bytes}-byte seal {name}, sample {repetition+1}',engines[name])
                        timing,records[name]=measurement(lambda:seal_sectors(KEY,VOLUME,requests,backend=engines[name]))
                        pending[name]=dict(backend=name,repetition=repetition+1,bytes=size,sectors=args.sectors,seal=timing,
                            ciphertext_sha256=hashlib.sha256(b''.join(records[name])).hexdigest(),stats_after_seal=check_session(engines[name]))
                    assert all(records[n]==records[NAMES[0]] for n in NAMES)
                    for name in order:
                        other={'native-parallel':'gpu-parallel','gpu':'native-parallel','gpu-parallel':'gpu'}[name]
                        opens=[(r[0],r[1],blob) for r,blob in zip(requests,records[other],strict=True)]
                        evidence.set_phase(f'{args.sector_bytes}-byte cross-open {name}, sample {repetition+1}',engines[name])
                        timing,recovered=measurement(lambda:open_sectors(KEY,VOLUME,opens,backend=engines[name]));assert recovered==plain
                        pending[name].update(open=timing,opened_producer=other,passed=True,stats_after_open=check_session(engines[name]))
                        report['rows'].append(pending[name]);evidence.checkpoint()
                for name,engine in engines.items():
                    bad=list(records['native-parallel']);bad[-1]=bad[-1][:-1]+bytes([bad[-1][-1]^1])
                    opens=[(r[0],r[1],blob) for r,blob in zip(requests,bad,strict=True)]
                    evidence.set_phase(f'{args.sector_bytes}-byte final-tag rejection: '+name,engine)
                    def reject():
                        try:open_sectors(KEY,VOLUME,opens,backend=engine)
                        except InvalidCiphertext:return True
                        raise AssertionError('Corrupted batch was accepted')
                    timing,rejected=measurement(reject);assert rejected
                    report['negative_checks'].append(dict(backend=name,rejected=True,no_partial_return=True,bytes=size,
                        sectors=args.sectors,measurement=timing,stats=check_session(engine)));evidence.checkpoint()
            report['cleanup']=cleanup(engines);assert all(v['closed'] and not v['gpu_errors'] for v in report['cleanup'].values())
        report['summary']={}
        for name in NAMES:
            rows=[r for r in report['rows'] if r['backend']==name]
            report['summary'][name]={direction:measures([r[direction] for r in rows],size) for direction in ('seal','open')}
        report.update(passed=True,benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (
            Path(__file__),Path(__file__).with_name('performance_support.py'),Path(__file__).with_name('sustain_gpu_parallel.py'))})
        evidence.emit('small_sector_comparison_complete',summary=report['summary'])
    except BaseException as error:report['error']=dict(type=type(error).__name__,detail=str(error));raise
    finally:evidence.finish()
if __name__=='__main__':main()
