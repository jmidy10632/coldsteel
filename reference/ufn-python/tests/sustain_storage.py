# SPDX-License-Identifier: Apache-2.0
"""Sustained authenticated file/sector cross-backend validation on public fixtures."""
from contextlib import ExitStack
from datetime import datetime,timezone
from pathlib import Path
import argparse,hashlib,json,shutil

from performance_support import (KEY,VOLUME,REFERENCE,ParallelNative,Evidence,fixture,file_sha,sha,
    metadata,measurement,measures,session,check_session,work_area,verify_runtime)
from coldsteel_ufn import InvalidCiphertext
from coldsteel_ufn.storage import encrypt_file,decrypt_file,seal_sectors,open_sectors

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profiles',type=Path,required=True);parser.add_argument('--report',type=Path,required=True)
    parser.add_argument('--work-dir',type=Path,required=True)
    parser.add_argument('--samples',type=int,choices=range(1,6),default=3)
    parser.add_argument('--file-mib',type=int,choices=(1,4,8,16,32,64),default=16)
    parser.add_argument('--sectors',type=int,default=4096)
    args=parser.parse_args()
    if not 1<=args.sectors<=4096:raise ValueError('Sector count must be in 1..4096')
    profile=json.loads(args.profiles.read_text(encoding='utf-8'))
    verify_runtime(profile['host']['runtime_source_sha256'])
    configs=profile['profiles'];info=metadata()
    report=dict(recorded_at_utc=datetime.now(timezone.utc).isoformat(),passed=False,**info,
        profile_sha256=sha(args.profiles),selected_profiles=configs,files=[],sectors=[],negative_checks=[],startup=[],default_baseline=[],
        method=dict(samples=args.samples,file_bytes=args.file_mib*1048576,file_chunk_bytes=65536,
            sector_count=args.sectors,sector_bytes=4096,backends=['native-parallel','gpu'],
            warmup='One small authenticated sector per configured CPU worker, or one on GPU; not the full sustained workload',
            includes='Complete API calls, KDF/authentication/CTR/state lifecycle; files also staged writes/fsync/publication',
            excludes='Fixture generation, session construction/warmup/closure, comparisons and evidence checkpoints',
            operation_order='Backend order alternates each repetition; both encryptions precede opens',
            cross_backend='Every timed open/decrypt reads the other backend output',
            process_cpu_metric='All process threads; excludes GPU execution and is not energy/power',
            negative_checks='Corrupt final file completion tag and final sector tag after all preceding records',
            default_baseline='One separate observation with unchanged default worker/queue settings when different; GPU-produced input for opens',
            public_fixtures_only=True,cryptanalysis_performed=False))
    evidence=Evidence(args.report,report)
    try:
        with work_area(args.work_dir) as folder:
            size=args.file_mib*1048576;source=folder/'source.bin';source.write_bytes(fixture(b'sustained-holdout-file',size))
            expected=file_sha(source);encoded={name:folder/(name+'.cs') for name in ('native-parallel','gpu')}
            with ExitStack() as stack:
                engines={}
                for name in ('native-parallel','gpu'):
                    evidence.set_phase('file session startup: '+name)
                    def start():
                        engine=stack.enter_context(session(name,configs['file']))
                        warm=[(i,0,bytes(512)) for i in range(configs['file']['workers'] if name=='native-parallel' else 1)]
                        seal_sectors(KEY,VOLUME,warm,backend=engine)
                        return engine
                    startup,engine=measurement(start);engines[name]=engine
                    report['startup'].append(dict(workload='file',backend=name,measurement=startup))
                for repeat in range(args.samples):
                    names=['native-parallel','gpu']
                    if repeat%2:names.reverse()
                    pending={}
                    for name in names:
                        engine=engines[name];evidence.set_phase(f'file encrypt {name}, sample {repeat+1}/{args.samples}',engine)
                        enc,_=measurement(lambda:encrypt_file(source,encoded[name],KEY,chunk_size=65536,overwrite=True,backend=engine))
                        pending[name]=dict(backend=name,repetition=repeat+1,bytes=size,records=size//65536,
                            encrypt=enc,produced_ciphertext_sha256=file_sha(encoded[name]),session_stats_after_encrypt=check_session(engine))
                        evidence.emit('encrypt_complete',kind='file',backend=name,repetition=repeat+1,seconds=enc['wall_seconds'])
                    for name in names:
                        engine=engines[name];other='gpu' if name=='native-parallel' else 'native-parallel'
                        restored=folder/(name+'-restored.bin');evidence.set_phase(f'file cross-decrypt {name}, sample {repeat+1}/{args.samples}',engine)
                        dec,_=measurement(lambda:decrypt_file(encoded[other],restored,KEY,overwrite=True,backend=engine))
                        assert file_sha(restored)==expected
                        pending[name].update(decrypt=dec,opened_producer=other,plaintext_sha256=expected,
                            opened_ciphertext_sha256=file_sha(encoded[other]),session_stats_after_decrypt=check_session(engine),passed=True)
                        report['files'].append(pending[name]);evidence.checkpoint()
                        evidence.emit('cross_decrypt_complete',kind='file',backend=name,repetition=repeat+1,seconds=dec['wall_seconds'])
                with ParallelNative() as baseline:
                    default=dict(workers=baseline.workers,max_in_flight=baseline.max_in_flight)
                    if any(default[k]!=configs['file'][k] for k in default):
                        evidence.set_phase('file default-settings validation observation',baseline)
                        path=folder/'default-baseline.cs';restored=folder/'default-baseline.bin'
                        seal_sectors(KEY,VOLUME,[(i,0,bytes(512)) for i in range(baseline.workers)],backend=baseline)
                        enc,_=measurement(lambda:encrypt_file(source,path,KEY,chunk_size=65536,backend=baseline))
                        dec,_=measurement(lambda:decrypt_file(encoded['gpu'],restored,KEY,backend=baseline))
                        assert file_sha(restored)==expected
                        decrypt_file(path,restored,KEY,overwrite=True,backend=engines['native-parallel'])
                        assert file_sha(restored)==expected
                        report['default_baseline'].append(dict(workload='file',bytes=size,config=default,sample_count=1,
                            encrypt=enc,decrypt=dec,encrypted_output_cross_checked=True,session_stats=check_session(baseline)))
                        evidence.checkpoint()
                for name,engine in engines.items():
                    other='gpu' if name=='native-parallel' else 'native-parallel'
                    bad=folder/(name+'-bad.cs');shutil.copyfile(encoded[other],bad)
                    with bad.open('r+b') as stream:
                        stream.seek(-1,2);value=stream.read(1);stream.seek(-1,2);stream.write(bytes([value[0]^1]))
                    dest=folder/(name+'-preserved.bin');dest.write_bytes(b'preserve existing destination')
                    evidence.set_phase('late file completion-tag rejection: '+name,engine)
                    def reject_file():
                        try:decrypt_file(bad,dest,KEY,overwrite=True,backend=engine)
                        except InvalidCiphertext:return True
                        raise AssertionError('Corrupted file was accepted')
                    duration,rejected=measurement(reject_file)
                    assert rejected and dest.read_bytes()==b'preserve existing destination'
                    assert not list(folder.glob('.coldsteel-*.tmp'))
                    report['negative_checks'].append(dict(workload='file',backend=name,bytes=size,
                        final_completion_tag_corrupted=True,rejected=True,destination_preserved=True,temporary_files_removed=True,
                        measurement=duration,session_stats=check_session(engine)))
                    evidence.checkpoint()
                report['file_backend_metadata']={n:dict(e.metadata) if hasattr(e,'metadata') else e.stats for n,e in engines.items()}
                evidence.set_phase('closing file sessions')
            report['file_cleanup']=dict(gpu_errors=engines['gpu'].metadata.get('gpu_cleanup_errors',[]),
                                        parallel_closed=engines['native-parallel'].closed)
            assert not report['file_cleanup']['gpu_errors'] and report['file_cleanup']['parallel_closed']
            requests=[(100000+i*17,11+i,fixture(f'sustained-sector-{i}'.encode(),4096)) for i in range(args.sectors)]
            plain=[row[2] for row in requests];total=args.sectors*4096
            with ExitStack() as stack:
                engines={}
                for name in ('native-parallel','gpu'):
                    evidence.set_phase('sector session startup: '+name)
                    def start():
                        engine=stack.enter_context(session(name,configs['sectors']))
                        seal_sectors(KEY,VOLUME,[(i,0,bytes(512)) for i in range(configs['sectors']['workers'] if name=='native-parallel' else 1)],backend=engine)
                        return engine
                    startup,engine=measurement(start);engines[name]=engine
                    report['startup'].append(dict(workload='sectors',backend=name,measurement=startup))
                for repeat in range(args.samples):
                    names=['native-parallel','gpu']
                    if repeat%2:names.reverse()
                    pending={};records={}
                    for name in names:
                        engine=engines[name];evidence.set_phase(f'sector seal {name}, sample {repeat+1}/{args.samples}',engine)
                        enc,records[name]=measurement(lambda:seal_sectors(KEY,VOLUME,requests,backend=engine))
                        pending[name]=dict(backend=name,repetition=repeat+1,sectors=args.sectors,bytes=total,seal=enc,
                            ciphertext_sha256=hashlib.sha256(b''.join(records[name])).hexdigest(),session_stats_after_seal=check_session(engine))
                        evidence.emit('encrypt_complete',kind='sectors',backend=name,repetition=repeat+1,seconds=enc['wall_seconds'])
                    assert records['native-parallel']==records['gpu']
                    for name in names:
                        engine=engines[name];other='gpu' if name=='native-parallel' else 'native-parallel'
                        opens=[(row[0],row[1],blob) for row,blob in zip(requests,records[other],strict=True)]
                        evidence.set_phase(f'sector cross-open {name}, sample {repeat+1}/{args.samples}',engine)
                        dec,recovered=measurement(lambda:open_sectors(KEY,VOLUME,opens,backend=engine))
                        assert recovered==plain
                        pending[name].update(open=dec,opened_producer=other,session_stats_after_open=check_session(engine),passed=True)
                        report['sectors'].append(pending[name]);evidence.checkpoint()
                        evidence.emit('cross_decrypt_complete',kind='sectors',backend=name,repetition=repeat+1,seconds=dec['wall_seconds'])
                with ParallelNative() as baseline:
                    default=dict(workers=baseline.workers,max_in_flight=baseline.max_in_flight)
                    if any(default[k]!=configs['sectors'][k] for k in default):
                        evidence.set_phase('sector default-settings validation observation',baseline)
                        seal_sectors(KEY,VOLUME,[(i,0,bytes(512)) for i in range(baseline.workers)],backend=baseline)
                        enc,baseline_records=measurement(lambda:seal_sectors(KEY,VOLUME,requests,backend=baseline))
                        assert baseline_records==records['gpu']
                        opens=[(row[0],row[1],blob) for row,blob in zip(requests,records['gpu'],strict=True)]
                        dec,recovered=measurement(lambda:open_sectors(KEY,VOLUME,opens,backend=baseline));assert recovered==plain
                        report['default_baseline'].append(dict(workload='sectors',bytes=total,sectors=args.sectors,config=default,
                            sample_count=1,seal=enc,open=dec,encrypted_output_cross_checked=True,session_stats=check_session(baseline)))
                        evidence.checkpoint()
                for name,engine in engines.items():
                    other='gpu' if name=='native-parallel' else 'native-parallel';bad=list(records[other])
                    bad[-1]=bad[-1][:-1]+bytes([bad[-1][-1]^1])
                    opens=[(row[0],row[1],blob) for row,blob in zip(requests,bad,strict=True)]
                    evidence.set_phase('late final-sector tag rejection: '+name,engine)
                    returned=[False]
                    def reject_batch():
                        try:
                            open_sectors(KEY,VOLUME,opens,backend=engine);returned[0]=True
                        except InvalidCiphertext:return True
                        raise AssertionError('Corrupted sector batch was accepted')
                    duration,rejected=measurement(reject_batch);assert rejected and not returned[0]
                    report['negative_checks'].append(dict(workload='sectors',backend=name,sectors=args.sectors,bytes=total,
                        final_sector_tag_corrupted=True,rejected=True,no_partial_return=True,
                        measurement=duration,session_stats=check_session(engine)))
                    evidence.checkpoint()
                report['sector_backend_metadata']={n:dict(e.metadata) if hasattr(e,'metadata') else e.stats for n,e in engines.items()}
                evidence.set_phase('closing sector sessions')
            report['sector_cleanup']=dict(gpu_errors=engines['gpu'].metadata.get('gpu_cleanup_errors',[]),
                                          parallel_closed=engines['native-parallel'].closed)
            assert not report['sector_cleanup']['gpu_errors'] and report['sector_cleanup']['parallel_closed']
            report['summary']={}
            for kind,enc,dec in (('files','encrypt','decrypt'),('sectors','seal','open')):
                report['summary'][kind]={}
                for name in ('native-parallel','gpu'):
                    rows=[row for row in report[kind] if row['backend']==name]
                    report['summary'][kind][name]={enc:measures([row[enc] for row in rows],rows[0]['bytes']),
                        dec:measures([row[dec] for row in rows],rows[0]['bytes'])}
        report.update(passed=True,benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p)
            for p in (Path(__file__),Path(__file__).with_name('performance_support.py'))})
        evidence.emit('sustained_complete',summary=report['summary'])
    except BaseException as error:
        report['error']=dict(type=type(error).__name__,detail=str(error));raise
    finally:evidence.finish()
if __name__=='__main__':main()
