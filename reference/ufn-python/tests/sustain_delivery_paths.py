# SPDX-License-Identifier: Apache-2.0
"""Sustained CPU/GPU composition and whole-object restart after handled interruption."""
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from pathlib import Path
import argparse, json, sys, time
from unittest.mock import patch

from performance_support import (REFERENCE, REPO, Evidence, fixture, file_sha, metadata,
    measurement, measures, sha, verify_runtime, work_area)
from sustain_gpu_parallel import session, check_session
from coldsteel_ufn import InvalidCiphertext
from coldsteel_ufn import storage
from delivery_support import transfer, assert_no_staging, InjectedInterruption
from coldsteel_privacy import files
from coldsteel_privacy.demo import fixture_credentials
from coldsteel_privacy.obfs4 import HelperBinary

BACKENDS=('native-parallel','gpu-parallel')
ROUTES=('opaque-file','direct-tls','opaque-tls','opaque-obfs4-tls')
ROOTS=tuple(fixture(b'v09-public-inner-'+bytes([i]),32) for i in range(2))
OUTERS=tuple(fixture(b'v09-public-outer-'+bytes([i]),32) for i in range(2))


@contextmanager
def storage_failure(kind):
    state={'triggered':False,'calls':0}
    if kind in ('wrap-write','unwrap-read'):
        owner=files.sodium if kind=='wrap-write' else files
        name='crypto_secretstream_xchacha20poly1305_push' if kind=='wrap-write' else 'read_exact'
        original=getattr(owner,name)
        def fail(*args,**kwargs):
            result=original(*args,**kwargs);state['calls']+=1
            if state['calls']==17:
                state['triggered']=True
                raise InjectedInterruption('Controlled wrapper I/O interruption')
            return result
    elif kind=='inner-write':
        owner=storage;name='_staged_output';original=storage._staged_output
        @contextmanager
        def fail(*args,**kwargs):
            with original(*args,**kwargs) as writer:
                class Writer:
                    def write(self,data):
                        state['calls']+=1
                        if state['calls']==3:
                            state['triggered']=True
                            raise InjectedInterruption('Controlled inner write interruption')
                        return writer.write(data)
                yield Writer()
    else:
        assert kind=='inner-read'
        owner=storage;name='_input_records';original=storage._input_records
        def fail(*args,**kwargs):
            for item in original(*args,**kwargs):
                state['calls']+=1
                if state['calls']==3:
                    state['triggered']=True
                    raise InjectedInterruption('Controlled inner read interruption')
                yield item
    with patch.object(owner,name,fail):
        yield state


class Run:
    def __init__(self,args,record,evidence,base,engines):
        self.args,self.record,self.evidence,self.base,self.engines=args,record,evidence,base,engines
        self.credentials=fixture_credentials(base/'identities')
        self.other_credentials=fixture_credentials(base/'other-identities')
        self.helper=HelperBinary(args.helper.resolve(),args.helper_sha256)
        self.control=HelperBinary(args.control_helper.resolve(),args.control_sha256)
        self.helper.verified_path();self.control.verified_path()
        self.sequence=0

    def keys(self):
        self.sequence+=1;slot=self.sequence%2
        return ROOTS[slot],OUTERS[slot],b'controlled-delivery-v09/'+str(self.sequence).encode(),slot

    def phase(self,label,backend):
        self.evidence.set_phase(label,self.engines[backend])

    def timed(self,label,backend,fn):
        self.phase(label,backend);timing,result=measurement(fn)
        check_session(self.engines[backend]);return timing,result

    def unwrap_and_decrypt(self,source,inner,opaque,folder,producer,root,outer,context,*,wrong_key=False):
        consumer=BACKENDS[1-BACKENDS.index(producer)]
        if opaque is not None:
            files.open_file(opaque,folder/'unwrapped',outer,context);inner=folder/'unwrapped'
        if wrong_key:
            preserved=folder/'wrong-key-preserved';preserved.write_bytes(b'keep existing plaintext')
            try:storage.decrypt_file(inner,preserved,ROOTS[1-ROOTS.index(root)],overwrite=True,backend=self.engines[consumer])
            except InvalidCiphertext:pass
            else:raise AssertionError('Wrong inner key accepted')
            assert preserved.read_bytes()==b'keep existing plaintext'
            self.record['wrong_inner_key_rejections']+=1
        storage.decrypt_file(inner,folder/'restored',root,backend=self.engines[consumer])
        assert file_sha(folder/'restored')==file_sha(source)
        check_session(self.engines[consumer]);assert_no_staging(folder)
        return consumer

    def positive(self,producer,route,repetition):
        with work_area(self.base/'positive') as folder:
            root,outer,context,slot=self.keys();size=self.args.file_mib*1048576
            source=folder/'plain';source.write_bytes(fixture(b'v09-soak-source',size))
            inner,opaque,received=folder/'inner',folder/'opaque',folder/'received'
            consumer=BACKENDS[1-BACKENDS.index(producer)]
            stages={};start=time.perf_counter();cpu=time.process_time()
            stages['inner_seal'],_=self.timed(f'{route} {producer} repeat {repetition}: inner seal',producer,
                lambda:storage.encrypt_file(source,inner,root,chunk_size=65536,backend=self.engines[producer]))
            wire_source=inner
            if route!='direct-tls':
                stages['opaque_seal'],_=self.timed('opaque wrapper seal',producer,lambda:files.seal_file(inner,opaque,outer,context))
                wire_source=opaque
            transport=None;delivered=wire_source
            if route!='opaque-file':
                control=self.control if route=='opaque-obfs4-tls' and repetition%2==0 else None
                stages['transport'],transport=self.timed('authenticated '+route,producer,
                    lambda:transfer(wire_source,received,self.credentials,context,route=route,folder=folder,
                        helper=self.helper,control=control,timeout=60))
                assert file_sha(received)==file_sha(wire_source);delivered=received
            if route!='direct-tls':
                stages['opaque_open'],_=self.timed('opaque wrapper open',consumer,lambda:files.open_file(delivered,folder/'unwrapped',outer,context))
                delivered=folder/'unwrapped'
            stages['inner_open'],_=self.timed('cross-backend inner open',consumer,
                lambda:storage.decrypt_file(delivered,folder/'restored',root,backend=self.engines[consumer]))
            timing=dict(wall_seconds=time.perf_counter()-start,process_cpu_seconds=time.process_time()-cpu)
            assert file_sha(folder/'restored')==file_sha(source)
            preserved=folder/'wrong-root';preserved.write_bytes(b'keep existing plaintext')
            try:storage.decrypt_file(delivered,preserved,ROOTS[1-slot],overwrite=True,backend=self.engines[consumer])
            except InvalidCiphertext:pass
            else:raise AssertionError('Wrong root key accepted')
            assert preserved.read_bytes()==b'keep existing plaintext'
            self.record['wrong_inner_key_rejections']+=1
            assert_no_staging(folder)
            row=dict(passed=True,producer=producer,consumer=consumer,route=route,repetition=repetition,plaintext_bytes=size,
                key_slot=slot,separate_inner_outer_keys=True,measurement=timing,stages=stages,transport=transport,
                plaintext_sha256=file_sha(source),delivered_object_bytes=wire_source.stat().st_size,
                producer_stats=check_session(self.engines[producer]),consumer_stats=check_session(self.engines[consumer]))
            self.record['rows'].append(row);self.evidence.checkpoint()

    def fault(self,producer,route,kind):
        with work_area(self.base/'faults') as folder:
            root,outer,context,slot=self.keys();source=folder/'plain';source.write_bytes(fixture(b'v09-fault-source',1048576))
            inner,opaque,received=folder/'inner',folder/'opaque',folder/'received'
            self.phase(f'{producer} {route}: {kind} then whole-object retry',producer)
            start=time.perf_counter();failure=None
            if kind=='inner-write':
                inner.write_bytes(b'keep existing ciphertext')
                with storage_failure(kind) as injection:
                    try:storage.encrypt_file(source,inner,root,chunk_size=65536,overwrite=True,backend=self.engines[producer])
                    except InjectedInterruption:pass
                    else:raise AssertionError('Write interruption did not fire')
                assert injection['triggered'] and inner.read_bytes()==b'keep existing ciphertext'
                assert_no_staging(folder);check_session(self.engines[producer])
                storage.encrypt_file(source,inner,root,chunk_size=65536,overwrite=True,backend=self.engines[producer])
                failure=dict(injection=injection,destination_preserved=True)
            else:
                storage.encrypt_file(source,inner,root,chunk_size=65536,backend=self.engines[producer])
            if kind in ('wrap-write','unwrap-read'):
                if kind=='unwrap-read':files.seal_file(inner,opaque,outer,context)
                target=opaque if kind=='wrap-write' else folder/'partial-unwrapped'
                with storage_failure(kind) as injection:
                    try:
                        if kind=='wrap-write':files.seal_file(inner,opaque,outer,context)
                        else:files.open_file(opaque,target,outer,context)
                    except InjectedInterruption:pass
                    else:raise AssertionError('Wrapper interruption did not fire')
                assert injection['triggered'] and not target.exists();assert_no_staging(folder)
                failure=dict(injection=injection,destination_absent=True)
                if kind=='wrap-write':files.seal_file(inner,opaque,outer,context)
            elif kind not in ('inner-read','inner-write'):
                wire_source=inner
                if route!='direct-tls':files.seal_file(inner,opaque,outer,context);wire_source=opaque
                if kind=='collision':received.write_bytes(b'keep existing received object')
                failure=transfer(wire_source,received,self.credentials,context,route=route,folder=folder,helper=self.helper,
                    mode=None if kind=='wrong-peer' else kind,other_credentials=self.other_credentials if kind=='wrong-peer' else None,timeout=8)
                assert_no_staging(folder)
                if kind=='collision':
                    assert received.read_bytes()==b'keep existing received object'
                    failure['destination_preserved']=True;received=folder/'retry-new-destination'
                else:assert not received.exists();failure['destination_absent']=True
                recovered=transfer(wire_source,received,self.credentials,context,route=route,folder=folder,helper=self.helper,timeout=20)
                assert file_sha(received)==file_sha(wire_source)
                if route=='opaque-obfs4-tls':assert failure['server_identity_sha256']==recovered['server_identity_sha256']
                failure['retry_transport']=recovered
                if route=='direct-tls':inner=received
                else:opaque=received
            elif kind=='inner-read':
                preserved=folder/'partial-inner';preserved.write_bytes(b'keep existing plaintext')
                with storage_failure(kind) as injection:
                    try:storage.decrypt_file(inner,preserved,root,overwrite=True,backend=self.engines[producer])
                    except InjectedInterruption:pass
                    else:raise AssertionError('Read interruption did not fire')
                assert injection['triggered'] and preserved.read_bytes()==b'keep existing plaintext'
                assert_no_staging(folder);check_session(self.engines[producer])
                failure=dict(injection=injection,destination_preserved=True)
            consumer=self.unwrap_and_decrypt(source,inner,opaque if opaque.exists() else None,folder,producer,root,outer,context,wrong_key=True)
            self.record['interruptions'].append(dict(passed=True,recovered=True,producer=producer,consumer=consumer,route=route,
                kind=kind,key_slot=slot,failure=failure,whole_object_retry=True,resumed=False,elapsed_seconds=time.perf_counter()-start,
                source_bytes=source.stat().st_size,producer_stats=check_session(self.engines[producer]),consumer_stats=check_session(self.engines[consumer])))
            self.evidence.checkpoint()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('profiles','work-dir','report','helper','control-helper'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--helper-sha256',required=True);parser.add_argument('--control-sha256',required=True)
    parser.add_argument('--file-mib',type=int,choices=(1,4,8,16,32),default=16)
    parser.add_argument('--samples',type=int,choices=range(1,6),default=3)
    parser.add_argument('--faults',choices=('all','none'),default='all');args=parser.parse_args()
    profile=json.loads(args.profiles.read_text(encoding='utf-8'));verify_runtime(profile['host']['runtime_source_sha256'])
    assert len(set(ROOTS+OUTERS))==4
    record=dict(passed=False,recorded_at_utc=datetime.now(timezone.utc).isoformat(),**metadata(),profile_sha256=sha(args.profiles),
        rows=[],interruptions=[],wrong_inner_key_rejections=0,method=dict(samples=args.samples,file_mib=args.file_mib,routes=list(ROUTES),
        backends=list(BACKENDS),faults=args.faults,fault_payload_bytes=1048576,all_crypto_stages_included=True,
        session_startup_warmup_fixture_generation_excluded=True,progress_and_received_object_checks_included=True,
        final_plaintext_comparison_excluded=True,wrapping_and_tls_run_on_cpu=True,public_fixtures_only=True,
        whole_object_retry_only=True,hard_parent_crash_power_loss_and_wan_not_tested=True,cryptanalysis_performed=False))
    evidence=Evidence(args.report,record)
    try:
        with work_area(args.work_dir) as base,ExitStack() as stack:
            engines={name:stack.enter_context(session(name,'file',profile)) for name in BACKENDS}
            run=Run(args,record,evidence,base,engines)
            for name in BACKENDS:
                path=base/(name+'-warm');plain=base/(name+'-warm-plain');plain.write_bytes(bytes(65536))
                storage.encrypt_file(plain,path,ROOTS[0],chunk_size=65536,backend=engines[name]);check_session(engines[name])
            for repetition in range(1,args.samples+1):
                order=BACKENDS if repetition%2 else tuple(reversed(BACKENDS))
                for route in ROUTES:
                    for producer in order:run.positive(producer,route,repetition)
            if args.faults=='all':
                for producer in BACKENDS:
                    for kind in ('wrap-write','unwrap-read','inner-write','inner-read'):run.fault(producer,'opaque-file',kind)
                    for route in ROUTES[1:]:
                        for kind in ('socket-drop','stall','missing-close','wrong-peer','collision'):run.fault(producer,route,kind)
                    for kind in ('kill-client','kill-server'):run.fault(producer,'opaque-obfs4-tls',kind)
            record['before_close']={name:check_session(engine) for name,engine in engines.items()}
        record['cleanup']={name:dict(closed=engine.closed,stats=check_session(engine),gpu_errors=engine.metadata.get('gpu_cleanup_errors',[]) if hasattr(engine,'metadata') else []) for name,engine in engines.items()}
        assert all(item['closed'] and not item['gpu_errors'] for item in record['cleanup'].values())
        assert len(record['rows'])==args.samples*8 and len(record['interruptions'])==(42 if args.faults=='all' else 0)
        record['summary']={route:{name:measures([row['measurement'] for row in record['rows'] if row['route']==route and row['producer']==name],args.file_mib*1048576) for name in BACKENDS} for route in ROUTES}
        record.update(passed=True,successful_plaintext_MiB=args.samples*8*args.file_mib,
            helper_sha256=args.helper_sha256.lower(),control_helper_sha256=args.control_sha256.lower(),
            benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (Path(__file__),Path(__file__).with_name('delivery_support.py'),Path(__file__).with_name('performance_support.py'),Path(__file__).with_name('sustain_gpu_parallel.py'))},
            privacy_source_sha256={p.relative_to(REPO/'obfuscation/python').as_posix():sha(p) for p in sorted((REPO/'obfuscation/python/coldsteel_privacy').glob('*.py'))},
            ephemeral_credentials_removed=True,public_network_used=False)
        evidence.emit('sustained_delivery_complete',successful_cases=len(record['rows']),interrupted_and_recovered=len(record['interruptions']))
    except BaseException as error:record['error']=dict(type=type(error).__name__,detail=str(error));raise
    finally:evidence.finish()


if __name__=='__main__':main()
