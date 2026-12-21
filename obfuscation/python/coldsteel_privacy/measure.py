"""Controlled local exposure observations, not a detector or security proof."""
from concurrent.futures import ThreadPoolExecutor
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

from .common import CELL_BYTES, PrivacyError, private_output
from .demo import external_work_directory, fixture_credentials
from .files import encoded_size, open_file, seal_file
from .network import TLSStream, receive_connected, send_file


def tls_records(data, arrivals):
    records, offset, arrival_index = [], 0, 0
    while offset < len(data):
        if len(data) - offset < 5:
            raise AssertionError('Incomplete captured TLS header')
        kind, version, length = struct.unpack_from('>BHH', data, offset)
        end = offset + 5 + length
        if end > len(data):
            raise AssertionError('Incomplete captured TLS record')
        while arrivals[arrival_index][0] < end:
            arrival_index += 1
        records.append({'type': kind, 'legacy_version': version, 'payload_bytes': length,
                        'arrival_monotonic': arrivals[arrival_index][1]})
        offset = end
    return records


def client_hello_metadata(data):
    # Read the complete synthetic ClientHello across its TLS handshake records.
    handshake, offset = bytearray(), 0
    while offset + 5 <= len(data):
        kind, _, length = struct.unpack_from('>BHH', data, offset)
        body = data[offset + 5:offset + 5 + length]
        if kind == 22:
            handshake.extend(body)
        offset += 5 + length
        if len(handshake) >= 4 and len(handshake) >= 4 + int.from_bytes(handshake[1:4], 'big'):
            break
    assert handshake and handshake[0] == 1
    body = bytes(handshake[4:4 + int.from_bytes(handshake[1:4], 'big')])
    position = 34
    position += 1 + body[position]
    length = int.from_bytes(body[position:position + 2], 'big')
    position += 2 + length
    position += 1 + body[position]
    total = int.from_bytes(body[position:position + 2], 'big')
    position += 2
    end = position + total
    assert end == len(body)
    extensions, groups = [], []
    while position < end:
        kind, length = struct.unpack_from('>HH', body, position)
        value = body[position + 4:position + 4 + length]
        assert len(value) == length
        extensions.append(kind)
        if kind == 10:
            assert int.from_bytes(value[:2], 'big') == len(value) - 2
            groups = [int.from_bytes(value[i:i + 2], 'big') for i in range(2, len(value), 2)]
        position += 4 + length
    return {'recognizable_tls_client_hello': True, 'sni_extension_present': 0 in extensions,
            'alpn_extension_present': 16 in extensions, 'extension_types': extensions,
            'supported_group_identifiers': groups}


def _capture_transfer(source, destination, client, server, context, padded, interval):
    """Forward only our generated loopback TLS stream and retain aggregate data."""
    with socket.socket() as listener, socket.socket() as proxy, ThreadPoolExecutor(max_workers=4) as executor:
        for endpoint in (listener, proxy):
            endpoint.bind(('127.0.0.1', 0))
            endpoint.listen(1)
            endpoint.settimeout(10)
        address, proxy_address = listener.getsockname(), proxy.getsockname()
        def receive():
            connected, _ = listener.accept()
            with connected:
                if padded:
                    return receive_connected(connected, destination, server, context, timeout_seconds=10)
                stream = TLSStream(connected, server, True, 10)
                count = 0
                with private_output(destination) as writer:
                    while chunk := stream.read(65536):
                        count += len(chunk)
                        if count > 65536:
                            raise PrivacyError('Control fixture exceeds its bound')
                        writer.write(chunk)
                    stream.shutdown()
                return {'output_bytes': count, 'profile': 'unshaped-native-TLS-control'}
        def pump(reader, writer):
            data, events = bytearray(), []
            reader.settimeout(10)
            while chunk := reader.recv(65536):
                data.extend(chunk)
                if len(data) > 1 << 20:
                    raise PrivacyError('Synthetic capture exceeds its bound')
                events.append((len(data), time.monotonic()))
                writer.sendall(chunk)
            try:
                writer.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            return bytes(data), events
        def forward():
            incoming, _ = proxy.accept()
            with incoming, socket.create_connection(address, timeout=10) as outgoing:
                c2s = executor.submit(pump, incoming, outgoing)
                s2c = executor.submit(pump, outgoing, incoming)
                return c2s.result(timeout=12), s2c.result(timeout=12)
        receiving = executor.submit(receive)
        forwarding = executor.submit(forward)
        trace = []
        start = time.monotonic()
        if padded:
            sent = send_file(*proxy_address, source, client, context=context,
                interval_seconds=interval, timeout_seconds=10, trace=trace)
        else:
            data = Path(source).read_bytes()
            assert len(data) <= 65536
            with socket.create_connection(proxy_address, timeout=10) as connected:
                stream = TLSStream(connected, client, False, 10)
                stream.sendall(data)
                stream.shutdown()
                sent = {'input_bytes': len(data), 'profile': 'unshaped-native-TLS-control'}
        received = receiving.result(timeout=12)
        captures = forwarding.result(timeout=12)
        duration = time.monotonic() - start
    assert Path(source).read_bytes() == Path(destination).read_bytes()
    observations, raw = {}, b''
    for name, (data, arrivals) in zip(('client_to_server', 'server_to_client'), captures):
        records = tls_records(data, arrivals)
        times = [item['arrival_monotonic'] for item in records]
        origin = times[0]
        for record in records:
            record['arrival_seconds_from_first_record'] = record.pop('arrival_monotonic') - origin
        observations[name] = {'wire_bytes': len(data), 'tcp_read_events': len(arrivals), 'tls_records': records}
        raw += data
    c2s = captures[0][0]
    gaps = [trace[i]['time_monotonic'] - trace[i - 1]['time_monotonic'] for i in range(1, len(trace))]
    return {'mode': 'padded' if padded else 'unshaped-TLS-control',
            'input_bytes': Path(source).stat().st_size, 'sent': sent, 'received': received,
            'duration_seconds': duration,
            'client_hello': client_hello_metadata(c2s), 'directions': observations,
            'application_cell_sizes': sorted({item['bytes'] for item in trace}),
            'requested_minimum_application_gap_seconds': interval if padded else None,
            'observed_application_gap_min_seconds': min(gaps) if gaps else None,
            'observed_application_gap_median_seconds': statistics.median(gaps) if gaps else None,
            'inner_canary_found_in_wire': b'COLDSTEEL-PRIVACY-CANARY-DO-NOT-EXPOSE' in raw,
            'coldsteel_alpn_label_found_in_wire': b'coldsteel-keyagile-pq/1' in raw}


def run_measurements(work_dir):
    base = external_work_directory(work_dir)
    with tempfile.TemporaryDirectory(prefix='privacy-measure-', dir=base) as temporary:
        folder = Path(temporary).resolve()
        assert folder.is_relative_to(base) and folder != base
        client, server = fixture_credentials(folder/'credentials')
        key, context = os.urandom(32), b'controlled-exposure/object-v1'
        files, network = [], []
        for size in (0, 1, 4095, 4096, 4097, 12000):
            marker = b'COLDSTEEL-PRIVACY-CANARY-DO-NOT-EXPOSE'
            content = (marker + b'\x00' * size)[:size]
            source = folder/f'private-source-COLDSTEEL-{size}.txt'
            wrapped, restored = folder/f'object-{size}.bin', folder/f'restored-{size}.bin'
            source.write_bytes(content)
            os.utime(source, (946684800, 946684800))
            start = time.perf_counter()
            sealed = seal_file(source, wrapped, key, context)
            seal_seconds = time.perf_counter() - start
            start = time.perf_counter()
            open_file(wrapped, restored, key, context)
            open_seconds = time.perf_counter() - start
            assert restored.read_bytes() == content
            ciphertext = wrapped.read_bytes()
            assert len(ciphertext) == encoded_size(size)
            files.append({'input_bytes': size, 'opaque_bytes': len(ciphertext),
                'data_cells': sealed['data_cells'], 'seal_seconds': seal_seconds,
                'open_seconds': open_seconds, 'filename_serialized': source.name.encode() in ciphertext,
                'canary_found_in_ciphertext': marker in ciphertext,
                'output_timestamp_fields_remain_present': {'mtime': hasattr(wrapped.stat(), 'st_mtime_ns'),
                    'ctime': hasattr(wrapped.stat(), 'st_ctime_ns')},
                'same_plaintext_rewrap_uses_fresh_header': None})
            second = folder/f'rewrap-{size}.bin'
            seal_file(source, second, key, context)
            files[-1]['same_plaintext_rewrap_uses_fresh_header'] = ciphertext[:24] != second.read_bytes()[:24]
        for size in (1000, 3000, 5000, 12000):
            source = folder/f'network-fixture-{size}.bin'
            source.write_bytes((b'COLDSTEEL-PRIVACY-CANARY-DO-NOT-EXPOSE' + b'\0' * size)[:size])
            for padded, interval in ((False, 0), (True, 0), (True, 0.005)):
                label = f'{size}-{int(padded)}-{interval}'
                network.append(_capture_transfer(source, folder/(label+'.received'), client, server,
                                                  context, padded, interval))
        return {'recorded_at_utc': datetime.now(timezone.utc).isoformat(),
            'fixture_scope': 'Synthetic local files and TCP loopback only; no third-party traffic or secrets captured.',
            'files': files, 'network': network,
            'remaining_exposure': ['TLS handshake and TLS classification', 'endpoint addresses and ports',
                'connection start/end and direction', 'size buckets, total volume and transfer duration',
                'scheduler, TCP buffering/segmentation, retransmission and congestion effects',
                'filesystem names, paths, sizes, timestamps, backups and prior versions'],
            'limitations': 'Small controlled observations, not independent classifier testing, anonymity, obfs4 interoperability, constant-time evidence, or a cryptanalytic security margin. Raw TLS bytes and test credentials are not retained in this report.'}


def write_report(work_dir, report):
    result = run_measurements(work_dir)
    path = Path(report)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8', newline='\n') as writer:
        writer.write(json.dumps(result, indent=2) + '\n')
    return result
