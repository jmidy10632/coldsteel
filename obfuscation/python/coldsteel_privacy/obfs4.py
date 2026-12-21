"""Managed obfs4 helper integration. The helper owns every obfs4 wire byte.

The parent implements PT startup/lifecycle and its documented local SOCKS5 API.
Inner authenticated TLS and its completion rules remain unchanged.
"""
import base64
from dataclasses import dataclass, field
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import socket
import struct
import subprocess
import threading
import time

from .common import PrivacyError, finite_number, private_output, io_path

PROFILE = 'COLDSTEEL-MANAGED-OBFS4-PQTLS13-v1'
MAX_CONTROL_LINE = 8192
MAX_STARTUP_BYTES = 65536


def _endpoint(host, port, allow_zero=False):
    if not isinstance(host, str):
        raise ValueError('An IP address string is required')
    address = ipaddress.ip_address(host)
    if type(port) is not int or not (0 if allow_zero else 1) <= port <= 65535:
        raise ValueError('Invalid endpoint port')
    return str(address), port


def _address_text(address):
    host, port = address
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def _parse_address(text):
    host, port = text.rsplit(':', 1)
    return _endpoint(host.strip('[]'), int(port))


def external_state(directory):
    path = io_path(directory).resolve()
    repository = io_path(Path(__file__).resolve().parents[3]).resolve()
    if path.is_relative_to(repository):
        raise ValueError('Transport state must remain outside the source repository')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


@dataclass(frozen=True)
class HelperBinary:
    path: Path
    sha256: str

    def verified_path(self):
        if not re.fullmatch(r'[0-9a-fA-F]{64}', self.sha256):
            raise ValueError('An explicit trusted helper SHA-256 is required')
        path = Path(self.path).resolve(strict=True)
        if not path.is_file():
            raise ValueError('A regular helper executable is required')
        with path.open('rb') as reader:
            actual = hashlib.file_digest(reader, 'sha256').hexdigest()
        if actual != self.sha256.lower():
            raise PrivacyError('Helper executable does not match its trusted checksum')
        return path


@dataclass(frozen=True)
class Bridge:
    host: str
    port: int
    cert: str = field(repr=False)
    iat_mode: int = 0

    def __post_init__(self):
        host, port = _endpoint(self.host, self.port)
        if ipaddress.ip_address(host).is_unspecified:
            raise ValueError('A concrete advertised bridge IP is required')
        object.__setattr__(self, 'host', host)
        if type(self.iat_mode) is not int or self.iat_mode not in (0, 1):
            raise ValueError('This profile supports iat-mode 0 or 1')
        if not isinstance(self.cert, str) or not re.fullmatch(r'[A-Za-z0-9+/]{69,72}={0,2}', self.cert):
            raise ValueError('Invalid obfs4 bridge certificate encoding')
        try:
            decoded = base64.b64decode(self.cert + '=' * (-len(self.cert) % 4), validate=True)
        except ValueError as error:
            raise ValueError('Invalid obfs4 bridge certificate encoding') from error
        if len(decoded) != 52:
            raise ValueError('Invalid obfs4 bridge certificate length')

    def to_dict(self):
        return {'schema_version': 1, 'transport': 'obfs4', 'host': self.host,
                'port': self.port, 'cert': self.cert, 'iat_mode': self.iat_mode}

    def write(self, filename):
        if io_path(filename).resolve().is_relative_to(io_path(Path(__file__).resolve().parents[3]).resolve()):
            raise ValueError('Bridge routing metadata must stay outside the source repository')
        with private_output(filename) as output:
            output.write((json.dumps(self.to_dict(), indent=2) + '\n').encode('utf-8'))

    @classmethod
    def read(cls, filename):
        with io_path(filename).open('rb') as reader:
            data = reader.read(4097)
        if len(data) > 4096:
            raise ValueError('Bridge configuration exceeds its size limit')
        def unique(fields):
            record = {}
            for key, value in fields:
                if key in record:
                    raise ValueError('Duplicate bridge configuration field')
                record[key] = value
            return record
        record = json.loads(data, object_pairs_hook=unique)
        expected = {'schema_version', 'transport', 'host', 'port', 'cert', 'iat_mode'}
        if (not isinstance(record, dict) or set(record) != expected
                or type(record['schema_version']) is not int or record['schema_version'] != 1
                or record['transport'] != 'obfs4'):
            raise ValueError('Unsupported bridge configuration')
        return cls(record['host'], record['port'], record['cert'], record['iat_mode'])


def _split_escaped(value, separator):
    fields, field, escaped = [], [], False
    for character in value:
        if escaped:
            # Preserve escapes for a subsequent '=' split when separating ','.
            if separator == ',' and character != ',':
                field.append('\\')
            field.append(character)
            escaped = False
        elif character == '\\':
            escaped = True
        elif character == separator:
            fields.append(''.join(field)); field = []
        else:
            field.append(character)
    if escaped:
        raise PrivacyError('Invalid managed-transport argument escaping')
    fields.append(''.join(field))
    return fields


def _server_arguments(token):
    if not token.startswith('ARGS:'):
        raise PrivacyError('Missing managed-transport server arguments')
    result = {}
    for field in _split_escaped(token[5:], ','):
        pair = _split_escaped(field, '=')
        if len(pair) != 2 or not pair[0] or pair[0] in result:
            raise PrivacyError('Invalid managed-transport server arguments')
        result[pair[0]] = pair[1]
    return result


class ManagedObfs4:
    """One supervised stock managed-transport process; no Tor daemon."""
    def __init__(self, binary, state_dir, role, *, forward_to=None,
                 bind_host='127.0.0.1', bind_port=0, iat_mode=0, startup_timeout=10, journal=None):
        if not isinstance(binary, HelperBinary) or role not in ('client', 'server'):
            raise ValueError('A pinned helper binary and valid role are required')
        if type(iat_mode) is not int or iat_mode not in (0, 1):
            raise ValueError('This profile supports iat-mode 0 or 1')
        self.binary, self.role = binary, role
        self.journal=journal
        if journal is not None:journal.validate_helper_state(state_dir)
        self.state = external_state(state_dir)
        self.timeout = finite_number(startup_timeout, 'startup_timeout', 0.1, 30)
        self.bind = _endpoint(bind_host, bind_port, allow_zero=True)
        self.iat_mode, self.address, self.arguments = iat_mode, None, None
        self.forward_to = None
        if role == 'server':
            if forward_to is None:
                raise ValueError('A local TLS forwarding endpoint is required')
            self.forward_to = _endpoint(*forward_to)
            if not ipaddress.ip_address(self.forward_to[0]).is_loopback:
                raise ValueError('The decoded TLS forwarding endpoint must be loopback')
        self.process = None
        self._lines = queue.Queue(maxsize=128)
        self._ready = threading.Event()
        self._reader = None
        self._stderr = None
        self._lock_fd = None

    def _read_control(self):
        try:
            count = 0
            while raw := self.process.stdout.readline(MAX_CONTROL_LINE + 1):
                if self._ready.is_set():
                    continue  # Drain bounded lines without retaining runtime logs.
                count += len(raw)
                if len(raw) > MAX_CONTROL_LINE or count > MAX_STARTUP_BYTES:
                    self._lines.put_nowait(PrivacyError('Managed-transport startup output exceeds limits'))
                    return
                try:
                    self._lines.put_nowait(raw.decode('ascii').strip())
                except (UnicodeDecodeError, queue.Full):
                    return
        finally:
            try: self._lines.put_nowait(None)
            except queue.Full: pass

    def _discard_stderr(self):
        # Logging is disabled. Drain any startup/runtime diagnostics without
        # retaining bridge parameters, state paths, or endpoint metadata.
        while self.process.stderr.read(4096):
            pass

    def start(self):
        if self.process is not None:
            raise ValueError('A managed helper instance is single-use')
        executable = self.binary.verified_path()
        environment = {key:value for key,value in os.environ.items() if not key.upper().startswith('TOR_PT_')}
        # Stock Go helpers append slash-separated filenames internally. An
        # explicit Win32 extended prefix disables slash conversion, so pass
        # the normal absolute spelling to the helper's own long-path support.
        state_name=str(self.state)
        if os.name=='nt' and state_name.startswith('\\\\?\\'):
            state_name='\\\\'+state_name[8:] if state_name.startswith('\\\\?\\UNC\\') else state_name[4:]
        environment.update(TOR_PT_MANAGED_TRANSPORT_VER='1', TOR_PT_STATE_LOCATION=state_name,
                           TOR_PT_EXIT_ON_STDIN_CLOSE='1')
        if self.role == 'client':
            environment['TOR_PT_CLIENT_TRANSPORTS'] = 'obfs4'
        else:
            environment.update(TOR_PT_SERVER_TRANSPORTS='obfs4',
                TOR_PT_SERVER_BINDADDR='obfs4-' + _address_text(self.bind),
                TOR_PT_ORPORT=_address_text(self.forward_to), TOR_PT_EXTENDED_SERVER_PORT='',
                TOR_PT_SERVER_TRANSPORT_OPTIONS=f'obfs4:iat-mode={self.iat_mode}')
        flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
        self._lock_fd = os.open(self.state/'parent.lock', os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
        os.write(self._lock_fd, str(os.getpid()).encode('ascii'))
        try:
            command=self.journal.helper_command(executable) if self.journal is not None and hasattr(self.journal,'helper_command') else [str(executable)]
            self.process = subprocess.Popen(command, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment,
                creationflags=flags, shell=False)
            if self.journal is not None:self.journal.track_helper(self.process)
        except Exception:
            self.close()
            raise
        self._reader = threading.Thread(target=self._read_control, daemon=True)
        self._stderr = threading.Thread(target=self._discard_stderr, daemon=True)
        self._reader.start(); self._stderr.start()
        deadline, version = time.monotonic() + self.timeout, False
        try:
            for _ in range(128):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise PrivacyError('Managed-transport startup timed out')
                try: line = self._lines.get(timeout=remaining)
                except queue.Empty as error:
                    raise PrivacyError('Managed-transport startup timed out') from error
                if isinstance(line, Exception): raise line
                if line is None:
                    raise PrivacyError('Managed-transport exited before initialization')
                fields = line.split(' ')
                if fields[0] == 'VERSION':
                    if fields != ['VERSION', '1'] or version:
                        raise PrivacyError('Unsupported managed-transport version')
                    version = True
                elif fields[0].endswith('-ERROR'):
                    raise PrivacyError('Managed-transport rejected its configuration')
                elif fields[0] == ('CMETHOD' if self.role == 'client' else 'SMETHOD'):
                    if not version or self.address is not None or fields[1] != 'obfs4':
                        raise PrivacyError('Invalid managed-transport method')
                    if self.role == 'client':
                        if len(fields) != 4 or fields[2] != 'socks5':
                            raise PrivacyError('SOCKS5 managed transport is required')
                        self.address = _parse_address(fields[3])
                        if not ipaddress.ip_address(self.address[0]).is_loopback:
                            raise PrivacyError('Helper SOCKS endpoint must remain loopback')
                    else:
                        if len(fields) != 4:
                            raise PrivacyError('Invalid managed-transport server method')
                        self.address = _parse_address(fields[2])
                        self.arguments = _server_arguments(fields[3])
                        if set(self.arguments) != {'cert', 'iat-mode'} or self.arguments['iat-mode'] != str(self.iat_mode):
                            raise PrivacyError('Unexpected obfs4 server parameters')
                elif line == ('CMETHODS DONE' if self.role == 'client' else 'SMETHODS DONE'):
                    if not version or self.address is None:
                        raise PrivacyError('Managed transport did not initialize obfs4')
                    self._ready.set()
                    return self
            raise PrivacyError('Managed-transport startup line limit exceeded')
        except Exception:
            self.close()
            raise

    def bridge(self, advertise_host=None):
        if self.role != 'server' or not self._ready.is_set():
            raise ValueError('An initialized server is required')
        return Bridge(advertise_host or self.address[0], self.address[1],
                      self.arguments['cert'], self.iat_mode)

    def close(self):
        try:
            if self.process is not None:
                if self.process.stdin and not self.process.stdin.closed:
                    self.process.stdin.close()
                try:
                    self.process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.process.terminate()
                    try: self.process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        self.process.kill(); self.process.wait(timeout=2)
                for thread in (self._reader, self._stderr):
                    if thread: thread.join(timeout=1)
                for stream in (self.process.stdout, self.process.stderr):
                    if stream: stream.close()
        finally:
            if self._lock_fd is not None:
                os.close(self._lock_fd)
                self._lock_fd = None
                (self.state/'parent.lock').unlink()

    def __enter__(self):
        return self.start()

    def __exit__(self, *ignored):
        self.close()


def _recv_exact(connected, count, deadline):
    data = bytearray()
    while len(data) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise PrivacyError('Managed transport connection timed out')
        connected.settimeout(remaining)
        chunk = connected.recv(count - len(data))
        if not chunk: raise PrivacyError('Incomplete SOCKS5 response')
        data.extend(chunk)
    return bytes(data)


def connect_obfs4(client, bridge, timeout_seconds=10):
    if not isinstance(client, ManagedObfs4) or client.role != 'client' or not client._ready.is_set():
        raise ValueError('An initialized managed client is required')
    if not isinstance(bridge, Bridge): raise TypeError('A validated Bridge is required')
    timeout = finite_number(timeout_seconds, 'timeout_seconds', 0.1, 3600)
    if client.process.poll() is not None:
        raise PrivacyError('Managed transport has stopped')
    deadline = time.monotonic() + timeout
    connected = socket.create_connection(client.address, timeout=timeout)
    try:
        connected.sendall(b'\x05\x01\x02')  # Require PT per-connection arguments.
        if _recv_exact(connected, 2, deadline) != b'\x05\x02':
            raise PrivacyError('SOCKS5 argument authentication was not selected')
        def escaped(value):
            return ''.join('\\'+char if char in '\\=;' else char for char in value)
        arguments = ('cert=' + escaped(bridge.cert) + ';iat-mode=' + str(bridge.iat_mode)).encode('ascii')
        if not 1 <= len(arguments) < 255:
            raise ValueError('Obfs4 arguments exceed this profile limit')
        connected.sendall(b'\x01' + bytes([len(arguments)]) + arguments + b'\x01\x00')
        if _recv_exact(connected, 2, deadline) != b'\x01\x00':
            raise PrivacyError('SOCKS5 transport arguments were rejected')
        address = ipaddress.ip_address(bridge.host)
        connected.sendall(b'\x05\x01\x00' + (b'\x01' if address.version == 4 else b'\x04')
                          + address.packed + struct.pack('>H', bridge.port))
        response = _recv_exact(connected, 4, deadline)
        if response[:3] != b'\x05\x00\x00':
            raise PrivacyError('Obfs4 connection failed')
        if response[3] == 1: length = 4
        elif response[3] == 4: length = 16
        elif response[3] == 3: length = _recv_exact(connected, 1, deadline)[0]
        else: raise PrivacyError('Invalid SOCKS5 response address')
        _recv_exact(connected, length + 2, deadline)
        return connected
    except Exception:
        connected.close()
        raise


def send_obfs4_file(source, credentials, binary, state_dir, bridge, **options):
    """Deliver through stock obfs4, with no direct-TLS fallback."""
    from .network import send_connected
    timeout = options.get('timeout_seconds', 30)
    journal=options.pop('journal',None)
    state=Path(state_dir)/'client' if journal is None else Path(state_dir)
    with ManagedObfs4(binary, state, 'client',journal=journal) as client:
        with connect_obfs4(client, bridge, timeout_seconds=timeout) as connected:
            result = send_connected(connected, source, credentials, **options)
    return result | {'outer_transport': PROFILE, 'iat_mode': bridge.iat_mode,
                     'helper_sha256': binary.sha256.lower()}


def receive_obfs4_one(destination, credentials, binary, state_dir, *,
                      bind_host='127.0.0.1', bind_port=0, advertise_host=None,
                      bridge_output=None, iat_mode=0, ready=None, **options):
    """One obfs4/TLS transfer. Only the outer obfs4 listener is exposed."""
    from .network import receive_connected
    timeout = finite_number(options.get('timeout_seconds', 30), 'timeout_seconds', 0.1, 3600)
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(timeout)
        journal=options.get('journal')
        state=Path(state_dir)/'server' if journal is None else Path(state_dir)
        with ManagedObfs4(binary, state, 'server',journal=journal,
                forward_to=listener.getsockname(), bind_host=bind_host,
                bind_port=bind_port, iat_mode=iat_mode) as server:
            bridge = server.bridge(advertise_host)
            if bridge_output is not None:
                bridge.write(bridge_output)
            if ready is not None:
                ready(bridge)
            connected, _ = listener.accept()
            with connected:
                result = receive_connected(connected, destination, credentials, **options)
    return result | {'outer_transport': PROFILE, 'iat_mode': iat_mode,
                     'helper_sha256': binary.sha256.lower()}
