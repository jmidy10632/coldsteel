"""Owned-loopback obfs4/TLS interoperability and exposure observations."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import socket
import statistics
import struct
import tempfile
import time

from .demo import external_work_directory, fixture_credentials
from .files import seal_file, open_file
from .measure import _capture_transfer, client_hello_metadata
from .network import receive_connected, send_connected
from .obfs4 import ManagedObfs4, connect_obfs4

CANARY = b'COLDSTEEL-OBFS4-TLS-PRIVATE-APPLICATION-CANARY'


def exchange(source, destination, credentials, client_binary, server_binary, folder,
             *, iat_mode=0, interval=0.005):
    """Observe only the wire between two stock helper processes, not local TLS."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    client_credentials, server_credentials = credentials
    with socket.socket() as listener, socket.socket() as relay, ThreadPoolExecutor(max_workers=4) as pool:
        for endpoint in (listener, relay):
            endpoint.bind(('127.0.0.1', 0)); endpoint.listen(1); endpoint.settimeout(20)
        def receiver():
            connected, _ = listener.accept()
            with connected:
                return receive_connected(connected, destination, server_credentials,
                                         context=b'controlled-obfs4/object-v1', timeout_seconds=20)
        receiving = pool.submit(receiver)
        with ManagedObfs4(server_binary, folder/'server', 'server',
                forward_to=listener.getsockname(), iat_mode=iat_mode) as server:
            bridge = server.bridge()
            def pump(reader, writer):
                reader.settimeout(20)
                data, events = bytearray(), []
                ending = 'eof'
                while True:
                    try:
                        chunk = reader.recv(65536)
                    except ConnectionResetError:
                        ending = 'reset'
                        break
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > 1 << 20:
                        raise ValueError('Controlled capture exceeds its work bound')
                    events.append({'time':time.monotonic(), 'bytes':len(chunk)})
                    try:
                        writer.sendall(chunk)
                    except (ConnectionResetError, BrokenPipeError):
                        ending = 'peer-closed-during-forward'
                        break
                try: writer.shutdown(socket.SHUT_WR)
                except OSError: pass
                return bytes(data), events, ending
            def forward():
                incoming, _ = relay.accept()
                with incoming, socket.create_connection((bridge.host, bridge.port), timeout=20) as outgoing:
                    first = pool.submit(pump, incoming, outgoing)
                    second = pool.submit(pump, outgoing, incoming)
                    return first.result(timeout=25), second.result(timeout=25)
            forwarding = pool.submit(forward)
            trace = []
            with ManagedObfs4(client_binary, folder/'client', 'client') as client:
                routed_bridge = replace(bridge, host=relay.getsockname()[0], port=relay.getsockname()[1])
                start = time.monotonic()
                with connect_obfs4(client, routed_bridge, timeout_seconds=20) as connected:
                    sent = send_connected(connected, source, client_credentials,
                        context=b'controlled-obfs4/object-v1', interval_seconds=interval,
                        timeout_seconds=20, trace=trace)
                received = receiving.result(timeout=25)
                application_duration = time.monotonic() - start
                # Stock PTs can retain a copy loop after both application TLS
                # endpoints finish. Stop the owned one-shot helpers before
                # waiting for the passive relay to observe TCP EOF.
                with ThreadPoolExecutor(max_workers=2) as stopping:
                    stopped = stopping.submit(client.close)
                    server.close()
                    stopped.result(timeout=8)
                captures = forwarding.result(timeout=25)
                duration = time.monotonic() - start
    assert Path(source).read_bytes() == Path(destination).read_bytes()
    observations, all_bytes = {}, b''
    for name, (data, events, ending) in zip(('client_to_server','server_to_client'), captures):
        origin = events[0]['time']
        gaps = [events[i]['time'] - events[i-1]['time'] for i in range(1,len(events))]
        observations[name] = {'wire_bytes':len(data), 'tcp_read_events':len(events),
            'observed_stream_ending':ending,
            'read_sizes':[event['bytes'] for event in events],
            'read_arrival_seconds_from_first':[event['time']-origin for event in events],
            'median_inter_read_gap_seconds':statistics.median(gaps) if gaps else None}
        all_bytes += data
    try:
        client_hello_metadata(captures[0][0])
        parses = True
    except (AssertionError, IndexError, ValueError, struct.error):
        parses = False
    gaps = [trace[i]['time_monotonic']-trace[i-1]['time_monotonic'] for i in range(1,len(trace))]
    return {'round_trip_passed':True, 'input_bytes':Path(source).stat().st_size,
        'iat_mode':iat_mode, 'requested_application_interval_seconds':interval,
        'application_cell_sizes':sorted({event['bytes'] for event in trace}),
        'minimum_application_write_gap_seconds':min(gaps) if gaps else None,
        'duration_seconds':duration, 'application_duration_seconds':application_duration,
        'tls':sent, 'received_tls':received,
        'wire':observations, 'outer_capture_parsed_by_direct_tls_clienthello_reader':parses,
        'canary_found_in_outer_wire':CANARY in all_bytes,
        'legacy_coldsteel_alpn_found_in_outer_wire':b'coldsteel-keyagile-pq/1' in all_bytes,
        'client_helper_sha256':client_binary.sha256.lower(),
        'server_helper_sha256':server_binary.sha256.lower()}


def run_demo(work_dir, binary):
    base = external_work_directory(work_dir)
    with tempfile.TemporaryDirectory(prefix='obfs4-demo-', dir=base) as temporary:
        folder = Path(temporary).resolve()
        assert folder.is_relative_to(base) and folder != base
        credentials = fixture_credentials(folder/'credentials')
        source, opaque, delivered, restored = [folder/name for name in ('inner.bin','opaque.bin','delivered.bin','restored.bin')]
        data = CANARY + os.urandom(10000)
        source.write_bytes(data)
        key, context = os.urandom(32), b'controlled-obfs4-file-v1'
        file_info = seal_file(source, opaque, key, context)
        transport = exchange(opaque, delivered, credentials, binary, binary, folder/'transport')
        open_file(delivered, restored, key, context)
        assert restored.read_bytes() == data
        return {'round_trip_passed':True, 'opaque_file':file_info, 'network':transport,
                'scope':'Synthetic owned-loopback demo. Raw captures and ephemeral credentials/state removed.',
                'limitations':'Obfs4 is randomized traffic, not HTTPS mimicry; endpoints, volume and timing remain observable.'}


def run_measurements(work_dir, binary, control_binary=None, repetitions=3):
    if type(repetitions) is not int or not 1 <= repetitions <= 5:
        raise ValueError('Controlled repetitions must be in 1..5')
    base = external_work_directory(work_dir)
    with tempfile.TemporaryDirectory(prefix='obfs4-measure-', dir=base) as temporary:
        folder = Path(temporary).resolve()
        assert folder.is_relative_to(base) and folder != base
        credentials = fixture_credentials(folder/'credentials')
        network, controls, interoperability = [], [], []
        for size in (1000,3000,12000):
            source = folder/f'source-{size}.bin'
            source.write_bytes((CANARY + b'\0'*size)[:size])
            controls.append(_capture_transfer(source, folder/f'direct-{size}.bin', *credentials,
                b'controlled-obfs4/object-v1', True, 0.005))
            for mode in (0,1):
                for interval in (0,0.005):
                    for repeat in range(repetitions):
                        case = f'{size}-{mode}-{interval}-{repeat}'
                        observed = exchange(source,folder/(case+'.received'),credentials,binary,binary,
                            folder/case,iat_mode=mode,interval=interval)
                        observed['repetition'] = repeat
                        network.append(observed)
        source = folder/'interop.bin'; source.write_bytes(CANARY*100)
        pairings = [('lyrebird','lyrebird',binary,binary)]
        if control_binary is not None:
            pairings += [('lyrebird','obfs4proxy-control',binary,control_binary),
                         ('obfs4proxy-control','lyrebird',control_binary,binary)]
        for index,(client_name,server_name,client,server) in enumerate(pairings):
            item = exchange(source,folder/f'interop-{index}.bin',credentials,client,server,
                            folder/f'interop-{index}',interval=0)
            interoperability.append({'client':client_name,'server':server_name,
                'round_trip_passed':item['round_trip_passed'], 'tls':item['tls'],
                'client_sha256':client.sha256,'server_sha256':server.sha256})
        summaries = []
        for size in (1000,3000,12000):
            for mode in (0,1):
                for interval in (0,0.005):
                    cases=[item for item in network if item['input_bytes']==size and item['iat_mode']==mode
                           and item['requested_application_interval_seconds']==interval]
                    lengths=[item['wire']['client_to_server']['wire_bytes'] for item in cases]
                    durations=[item['duration_seconds'] for item in cases]
                    summaries.append({'input_bytes':size,'iat_mode':mode,'interval_seconds':interval,
                        'samples':len(cases),'client_wire_bytes_min':min(lengths),
                        'client_wire_bytes_median':statistics.median(lengths),'client_wire_bytes_max':max(lengths),
                        'duration_seconds_median':statistics.median(durations)})
        return {'recorded_at_utc':datetime.now(timezone.utc).isoformat(),
            'fixture_scope':'Synthetic local files and loopback only. No Tor daemon, relay, public bridge, or third-party application traffic used.',
            'network':network,'direct_padded_tls_controls':controls,'summary':summaries,
            'interoperability':interoperability,'repetitions_per_case':repetitions,
            'remaining_exposure':['obfs4 endpoint IPs and ports','connection start/end, direction, duration and total volume',
                'potential transport and implementation fingerprints','traffic correlation and deployment-specific classification',
                'local TLS/SOCKS hops, process/state files, filesystem and endpoint compromise'],
            'limitations':'Small controlled observations and compatibility tests, not independent classifier validation, HTTPS camouflage, anonymity, active-probing certification or cryptanalytic security-margin research. Raw captures, live bridge configurations, helper state and private fixture credentials are not retained in this report.'}


def write_report(work_dir, report, binary):
    result = run_measurements(work_dir, binary)
    path = Path(report); path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x',encoding='utf-8',newline='\n') as writer:
        writer.write(json.dumps(result,indent=2)+'\n')
    return result
