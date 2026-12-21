# SPDX-License-Identifier: Apache-2.0
"""Calibrate bounded native authentication workers feeding one GPU coordinator."""
import argparse,hashlib,json,random,sys
from pathlib import Path
from datetime import datetime,timezone
from performance_support import (KEY,VOLUME,REFERENCE,ParallelNative,Evidence,fixture,file_sha,sha,
    metadata,measurement,choose,check_session,work_area,new_json)
from coldsteel_ufn import ParallelGPU as ParallelNative
from coldsteel_ufn.storage import encrypt_file,decrypt_file,seal_sectors,open_sectors

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',type=Path,required=True);parser.add_argument('--profile-output',type=Path,required=True)
    parser.add_argument('--work-dir',type=Path,required=True)
    parser.add_argument('--samples',type=int,choices=range(1,5),default=2)
    parser.add_argument('--worker-counts',type=int,nargs='+')
    args=parser.parse_args()
    if args.profile_output.exists():raise FileExistsError(args.profile_output)
    info=metadata();available=info['process_cpu_count'] or 1
    workers=sorted(set(args.worker_counts or [x for x in (1,2,4,8,12,16) if x<=available]))
    if not workers or any(not 1<=w<=32 for w in workers):raise ValueError('Worker candidates must be in 1..32')
    record=dict(recorded_at_utc=datetime.now(timezone.utc).isoformat(),passed=False,**info,rows=[],
        method=dict(samples=args.samples,worker_candidates=workers,worker_queue_multiplier=2,
            queue_multipliers=[1,2,4],queue_worker_candidates='Best two worker counts for each workload, chosen from worker screening',
            selection='Median complete encrypt+decrypt time; prefer fewer workers/smaller queue within 5% of fastest',
            file_bytes=2097152,file_chunk_bytes=65536,sector_count=128,sector_bytes=4096,
            warmup='One authenticated 512-byte sector per worker in each new session; no full workload warmup',
            includes='Key derivation, authentication, CTR, per-job lifecycle; files also ordered staging, fsync and publication',
            excludes='Session construction/closure, fixture generation, digest comparison and evidence checkpoint writes',
            ordering='Deterministically shuffled configurations each repetition',
            process_cpu_metric='Process CPU time across all threads; not a power/energy measurement',
            public_fixtures_only=True,cryptanalysis_performed=False))
    evidence=Evidence(args.report,record)
    try:
        with work_area(args.work_dir) as folder:
            source=folder/'source.bin';source.write_bytes(fixture(b'tuning-file',2097152));expected=file_sha(source)
            requests=[(500+i,7,fixture(f'tuning-sector-{i}'.encode(),4096)) for i in range(128)]
            expected_plain=[row[2] for row in requests]
            def run_config(phase,kind,w,q,repeat):
                with ParallelNative(workers=w,max_in_flight=q) as engine:
                    evidence.set_phase(f'{phase} {kind}: workers={w}, queue={q}, sample={repeat+1}',engine)
                    seal_sectors(KEY,VOLUME,[(i,0,bytes(512)) for i in range(w)],backend=engine)
                    if kind=='file':
                        encoded=folder/'encoded.cs';restored=folder/'restored.bin'
                        enc,_=measurement(lambda:encrypt_file(source,encoded,KEY,chunk_size=65536,overwrite=True,backend=engine))
                        dec,_=measurement(lambda:decrypt_file(encoded,restored,KEY,overwrite=True,backend=engine))
                        assert file_sha(restored)==expected
                    else:
                        enc,records=measurement(lambda:seal_sectors(KEY,VOLUME,requests,backend=engine))
                        opens=[(row[0],row[1],blob) for row,blob in zip(requests,records,strict=True)]
                        dec,plain=measurement(lambda:open_sectors(KEY,VOLUME,opens,backend=engine))
                        assert plain==expected_plain
                    row=dict(phase=phase,kind=kind,workers=w,max_in_flight=q,repetition=repeat+1,
                             encrypt=enc,decrypt=dec,session_stats=check_session(engine),passed=True)
                evidence.set_phase('between configurations')
                assert engine.closed and not engine.metadata.get('gpu_cleanup_errors',[])
                assert row['session_stats']['gpu_requests_pending']==0
                assert row['session_stats']['worker_sessions_created']==row['session_stats']['worker_sessions_closed']
                record['rows'].append(row);evidence.checkpoint()
                evidence.emit('sample_complete',phase=phase,kind=kind,workers=w,max_in_flight=q,
                              round_trip_seconds=round(enc['wall_seconds']+dec['wall_seconds'],4))
            rng=random.Random(20261220)
            for repeat in range(args.samples):
                configs=[(kind,w,min(128,2*w)) for kind in ('file','sectors') for w in workers]
                rng.shuffle(configs)
                for kind,w,q in configs:run_config('workers',kind,w,q,repeat)
            queue_candidates={}
            for kind in ('file','sectors'):
                _,scores=choose(record['rows'],kind)
                top=sorted({row['workers'] for row in scores[:2]})
                queue_candidates[kind]=[(w,min(128,w*multiple)) for w in top for multiple in (1,2,4)]
            record['queue_candidates']={k:[dict(workers=w,max_in_flight=q) for w,q in v] for k,v in queue_candidates.items()}
            for repeat in range(args.samples):
                configs=[(kind,w,q) for kind,items in queue_candidates.items() for w,q in items];rng.shuffle(configs)
                for kind,w,q in configs:run_config('queues',kind,w,q,repeat)
        selected={};scores={}
        for kind in ('file','sectors'):
            selected[kind],scores[kind]=choose([r for r in record['rows'] if r['phase']=='queues'],kind)
        profile=dict(schema=1,recorded_at_utc=datetime.now(timezone.utc).isoformat(),host=info,
            profiles=selected,selection_rule=record['method']['selection'],tuning_report_sha256_pending=True,
            runtime_defaults_changed=False,automatically_loaded=False,workload_scope='Exploratory host-specific settings; confirm on holdout sustained workloads')
        record.update(selected=selected,queue_scores=scores,passed=True,
            benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (Path(__file__),Path(__file__).with_name('performance_support.py'))})
        evidence.emit('tuning_complete',selected=selected)
    except BaseException as error:
        record['error']=dict(type=type(error).__name__,detail=str(error));raise
    finally:evidence.finish()
    profile.pop('tuning_report_sha256_pending');profile['tuning_report_sha256']=sha(args.report)
    new_json(args.profile_output,profile)
if __name__=='__main__':main()
