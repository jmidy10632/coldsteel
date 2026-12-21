"""Managed-helper, TLS composition, CLI and owned-loopback exposure checks."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE))
from coldsteel_privacy.common import PrivacyError
from coldsteel_privacy.demo import external_work_directory, fixture_credentials
from coldsteel_privacy.files import seal_file, open_file
from coldsteel_privacy.obfs4 import (Bridge, HelperBinary, ManagedObfs4, _server_arguments,
    connect_obfs4, external_state, receive_obfs4_one, send_obfs4_file)
from coldsteel_privacy.obfs4_measure import run_measurements

BASE = BINARY = CONTROL = CREDENTIALS = OTHER = EXPOSURE = None


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='case-',dir=BASE)
        self.folder = Path(self.temp.name).resolve()
        assert self.folder.is_relative_to(BASE) and self.folder != BASE

    def tearDown(self):
        assert self.folder.is_relative_to(BASE) and self.folder != BASE
        self.temp.cleanup()

    def transfer(self, *, client_credentials=None, receive_context=b'object-v1'):
        source, destination = self.folder/'source.bin', self.folder/'received.bin'
        source.write_bytes(b'COLDSTEEL owned-loopback interoperability fixture'*200)
        ready, errors = queue.Queue(), []
        with ThreadPoolExecutor(max_workers=1) as pool:
            receiving = pool.submit(receive_obfs4_one,destination,CREDENTIALS[1],BINARY,
                self.folder/'receive-state',ready=ready.put,timeout_seconds=3,context=receive_context)
            bridge = ready.get(timeout=5)
            try:
                sent = send_obfs4_file(source,client_credentials or CREDENTIALS[0],BINARY,
                    self.folder/'send-state',bridge,timeout_seconds=3,context=b'object-v1',interval_seconds=0)
            except (OSError,ValueError) as error:
                errors.append(type(error).__name__); sent=None
            try: received=receiving.result(timeout=10)
            except (OSError,ValueError) as error:
                errors.append(type(error).__name__); received=None
        return source,destination,sent,received,errors

    def test_binary_checksum_required_before_execution(self):
        managed=ManagedObfs4(HelperBinary(BINARY.path,'0'*64),self.folder/'state','client')
        with self.assertRaises(PrivacyError): managed.start()
        self.assertIsNone(managed.process)

    def test_bridge_config_round_trip_and_no_overwrite(self):
        bridge=Bridge('127.0.0.1',1234,base64.b64encode(os.urandom(52)).decode().rstrip('='),1)
        path=self.folder/'bridge.json'; bridge.write(path)
        self.assertEqual(Bridge.read(path),bridge)
        self.assertNotIn(bridge.cert,repr(bridge))
        with self.assertRaises(FileExistsError): bridge.write(path)

    def test_bridge_config_rejects_bad_types_versions_and_duplicates(self):
        valid=Bridge('127.0.0.1',1234,base64.b64encode(os.urandom(52)).decode().rstrip('=')).to_dict()
        for key,value in [('schema_version',True),('transport','plain'),('host',123),('port',0),('iat_mode',2),('cert','invalid')]:
            record=valid|{key:value}; path=self.folder/'bad.json'
            path.write_text(json.dumps(record))
            with self.assertRaises((ValueError,TypeError)): Bridge.read(path)
        path.write_text('{"schema_version":1,"schema_version":1}')
        with self.assertRaises(ValueError): Bridge.read(path)
        path.write_bytes(b' '*4097)
        with self.assertRaises(ValueError): Bridge.read(path)

    def test_source_tree_cannot_receive_private_state_or_bridge_config(self):
        repo=HERE.parents[1]
        with self.assertRaises(ValueError): external_state(repo/'obfuscation/forbidden-state')
        bridge=Bridge('127.0.0.1',1234,base64.b64encode(os.urandom(52)).decode().rstrip('='))
        with self.assertRaises(ValueError): bridge.write(repo/'obfuscation/forbidden-bridge.json')

    def test_pt_argument_escaping_and_duplicate_rejection(self):
        self.assertEqual(_server_arguments(r'ARGS:example=a\=b\,c,mode=0'),{'example':'a=b,c','mode':'0'})
        for value in ('ARGS:a=1,a=2','ARGS:','ARGS:a=1\\','WRONG:a=1'):
            with self.assertRaises(PrivacyError): _server_arguments(value)

    def test_nonlocal_decoded_forwarding_endpoint_rejected(self):
        with self.assertRaises(ValueError):
            ManagedObfs4(BINARY,self.folder/'state','server',forward_to=('192.0.2.1',443))

    def test_supervised_helper_timeout_and_process_cleanup(self):
        # A trusted local interpreter with no stdin script waits for EOF; it is
        # intentionally not a PT. Use the base executable, not a venv launcher.
        executable=Path(sys.base_prefix)/('python.exe' if os.name=='nt' else 'bin/python3')
        with executable.open('rb') as reader: checksum=hashlib.file_digest(reader,'sha256').hexdigest()
        managed=ManagedObfs4(HelperBinary(executable,checksum),self.folder/'timeout','client',startup_timeout=0.15)
        with self.assertRaises(PrivacyError): managed.start()
        self.assertIsNotNone(managed.process.poll())
        self.assertFalse((managed.state/'parent.lock').exists())

    def test_native_startup_error_releases_state_lock(self):
        with socket.socket() as occupied:
            occupied.bind(('127.0.0.1',0)); occupied.listen(1)
            managed=ManagedObfs4(BINARY,self.folder/'collision','server',
                forward_to=occupied.getsockname(),bind_port=occupied.getsockname()[1])
            with self.assertRaises(PrivacyError): managed.start()
            self.assertIsNotNone(managed.process.poll())
            self.assertFalse((managed.state/'parent.lock').exists())

    def test_exclusive_state_ownership(self):
        with ManagedObfs4(BINARY,self.folder/'locked','client') as first:
            second=ManagedObfs4(BINARY,self.folder/'locked','client')
            with self.assertRaises(FileExistsError): second.start()
            self.assertIsNone(second.process)
            self.assertIsNone(first.process.poll())
        self.assertFalse((first.state/'parent.lock').exists())

    def test_native_identity_persists_across_clean_restart(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0)); listener.listen(1)
            state=self.folder/'persistent'
            with ManagedObfs4(BINARY,state,'server',forward_to=listener.getsockname()) as first:
                certificate=first.bridge().cert
            with ManagedObfs4(BINARY,state,'server',forward_to=listener.getsockname()) as second:
                self.assertEqual(second.bridge().cert,certificate)

    def test_no_direct_tls_fallback_on_helper_failure(self):
        bad=HelperBinary(BINARY.path,'0'*64)
        bridge=Bridge('127.0.0.1',1234,base64.b64encode(os.urandom(52)).decode().rstrip('='))
        with patch('coldsteel_privacy.network.send_connected') as direct:
            with self.assertRaises(PrivacyError):
                send_obfs4_file(self.folder/'absent',CREDENTIALS[0],bad,self.folder/'state',bridge)
            direct.assert_not_called()

    def test_incorrect_obfs4_server_parameters_release_no_decoded_stream(self):
        with socket.socket() as target:
            target.bind(('127.0.0.1',0)); target.listen(1); target.settimeout(0.1)
            with ManagedObfs4(BINARY,self.folder/'server','server',forward_to=target.getsockname()) as server:
                with ManagedObfs4(BINARY,self.folder/'client','client') as client:
                    wrong=replace(server.bridge(),cert=base64.b64encode(os.urandom(52)).decode().rstrip('='))
                    with self.assertRaises((PrivacyError,OSError)):
                        connect_obfs4(client,wrong,timeout_seconds=0.2)
                    with self.assertRaises(socket.timeout): target.accept()

    def test_inner_tls_authentication_and_completion_survive_transport(self):
        source,destination,sent,received,errors=self.transfer()
        self.assertFalse(errors)
        self.assertEqual(source.read_bytes(),destination.read_bytes())
        self.assertEqual(sent['group'],'X25519MLKEM768')
        self.assertEqual(received['cipher'],'TLS_CHACHA20_POLY1305_SHA256')
        self.assertEqual(sent['outer_transport'],'COLDSTEEL-MANAGED-OBFS4-PQTLS13-v1')

    def test_obfs4_does_not_replace_inner_peer_pin_validation(self):
        bad=replace(CREDENTIALS[0],peer_certificate=OTHER[0].peer_certificate)
        _,destination,_,received,errors=self.transfer(client_credentials=bad)
        self.assertTrue(errors); self.assertIsNone(received); self.assertFalse(destination.exists())

    def test_obfs4_does_not_replace_inner_context_validation(self):
        _,destination,_,received,errors=self.transfer(receive_context=b'other-object')
        self.assertTrue(errors); self.assertIsNone(received); self.assertFalse(destination.exists())

    def test_real_obfs4_send_receive_cli(self):
        bridge=self.folder/'bridge.json'; destination=self.folder/'received.bin'
        source=self.folder/'input.bin'; source.write_bytes(b'owned CLI through obfs4'*200)
        common=['--helper',str(BINARY.path),'--helper-sha256',BINARY.sha256,'--timeout','5']
        client,server=CREDENTIALS
        receiver=[sys.executable,'-B',str(HERE/'run.py'),'obfs4-receive',*common,
            '--state-dir',str(self.folder/'server-state'),'--port','0','--bridge-output',str(bridge),
            '--cert',str(server.certificate),'--identity-key',str(server.private_key),
            '--peer-cert',str(server.peer_certificate),str(destination)]
        sender=[sys.executable,'-B',str(HERE/'run.py'),'obfs4-send',*common,
            '--state-dir',str(self.folder/'client-state'),'--bridge-file',str(bridge),'--interval','0',
            '--cert',str(client.certificate),'--identity-key',str(client.private_key),
            '--peer-cert',str(client.peer_certificate),str(source)]
        flags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0
        process=subprocess.Popen(receiver,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,creationflags=flags)
        try:
            deadline=time.monotonic()+5
            while not bridge.exists() and process.poll() is None and time.monotonic()<deadline:
                time.sleep(0.025)
            self.assertTrue(bridge.exists(),'Receiver did not produce its ready bridge configuration')
            sent=subprocess.run(sender,capture_output=True,text=True,timeout=10,creationflags=flags)
            stdout,stderr=process.communicate(timeout=10)
            self.assertEqual(sent.returncode,0,sent.stderr)
            self.assertEqual(process.returncode,0,stderr)
            self.assertEqual(destination.read_bytes(),source.read_bytes())
            self.assertEqual(json.loads(stdout)['helper_sha256'],BINARY.sha256.lower())
        finally:
            if process.poll() is None: process.terminate(); process.wait(timeout=2)

    def test_real_inner_cipher_file_through_opaque_obfs4_tls_chain(self):
        sys.path.insert(0,str(HERE.parents[1]/'reference/ufn-python'))
        from coldsteel_ufn.storage import encrypt_file, decrypt_file
        source=self.folder/'plain.txt'; source.write_bytes(b'Actual COLDSTEEL authenticated inner object')
        inner,opaque,received,unwrapped,restored=[self.folder/name for name in ('inner.bin','opaque.bin','received.bin','unwrapped.bin','restored.txt')]
        inner_key,outer_key=os.urandom(32),os.urandom(32)
        encrypt_file(source,inner,inner_key); seal_file(inner,opaque,outer_key,b'inner-object')
        ready=queue.Queue()
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending=pool.submit(receive_obfs4_one,received,CREDENTIALS[1],BINARY,self.folder/'server',ready=ready.put,timeout_seconds=5)
            send_obfs4_file(opaque,CREDENTIALS[0],BINARY,self.folder/'client',ready.get(timeout=5),interval_seconds=0,timeout_seconds=5)
            pending.result(timeout=10)
        open_file(received,unwrapped,outer_key,b'inner-object'); decrypt_file(unwrapped,restored,inner_key)
        self.assertEqual(restored.read_bytes(),source.read_bytes())

    def test_repeated_exposure_matrix_and_cross_implementation_interoperability(self):
        global EXPOSURE
        EXPOSURE=run_measurements(BASE/'measurements',BINARY,CONTROL,repetitions=3)
        self.assertEqual(len(EXPOSURE['network']),36)
        self.assertEqual(len(EXPOSURE['direct_padded_tls_controls']),3)
        self.assertEqual(len(EXPOSURE['interoperability']),3)
        for item in EXPOSURE['interoperability']: self.assertTrue(item['round_trip_passed'])
        for item in EXPOSURE['network']:
            self.assertTrue(item['round_trip_passed'])
            self.assertFalse(item['canary_found_in_outer_wire'])
            self.assertFalse(item['legacy_coldsteel_alpn_found_in_outer_wire'])
            self.assertFalse(item['outer_capture_parsed_by_direct_tls_clienthello_reader'])
            self.assertEqual(item['application_cell_sizes'],[4096])


def main():
    global BASE,BINARY,CONTROL,CREDENTIALS,OTHER
    parser=argparse.ArgumentParser()
    parser.add_argument('--helper',required=True); parser.add_argument('--helper-sha256',required=True)
    parser.add_argument('--control-helper',required=True); parser.add_argument('--control-sha256',required=True)
    parser.add_argument('--work-dir',required=True); parser.add_argument('--report',required=True)
    parser.add_argument('--exposure-report',required=True)
    args=parser.parse_args(); BASE=external_work_directory(args.work_dir)
    BINARY=HelperBinary(Path(args.helper).resolve(),args.helper_sha256); BINARY.verified_path()
    CONTROL=HelperBinary(Path(args.control_helper).resolve(),args.control_sha256); CONTROL.verified_path()
    with tempfile.TemporaryDirectory(prefix='tls-identities-',dir=BASE) as temporary:
        fixture=Path(temporary).resolve(); assert fixture.is_relative_to(BASE) and fixture!=BASE
        CREDENTIALS=fixture_credentials(fixture/'main'); OTHER=fixture_credentials(fixture/'other')
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    sources={path.relative_to(HERE).as_posix():hashlib.sha256(path.read_bytes()).hexdigest()
             for path in sorted(HERE.rglob('*.py'))}
    report={'recorded_at_utc':datetime.now(timezone.utc).isoformat(),'passed':result.wasSuccessful(),
        'tests_run':result.testsRun,'failures':[case.id() for case,_ in result.failures],
        'errors':[case.id() for case,_ in result.errors],'source_sha256':sources,
        'lyrebird_sha256':BINARY.sha256.lower(),'compatibility_control_sha256':CONTROL.sha256.lower(),
        'obfs4_exposure_cases':36,'direct_tls_controls':3,'interoperability_pairings':3,
        'scope':'Functional helper supervision, configuration, pinned TLS composition, CLI and synthetic owned-loopback observations only.',
        'limits':'No public bridge, Tor daemon or third-party application traffic used; no classifier/active-probing certification or cryptanalytic research.'}
    for filename,value in ((args.report,report),(args.exposure_report,EXPOSURE)):
        path=Path(filename); path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8')
    return 0 if result.wasSuccessful() else 1


if __name__=='__main__': raise SystemExit(main())
