"""Bounded framing, file publication, and pacing; no cryptographic primitive."""
from contextlib import contextmanager
import hashlib
import math
import os
from pathlib import Path
import stat
import tempfile
import time

CELL_BYTES = 4096
MAX_BYTES = 1 << 30  # Parser/work guard, not an approved cryptographic lifetime.
MAX_CONTEXT = 1024


def io_path(value):
    """Pass explicit extended paths to Windows I/O without registry changes."""
    path=os.fspath(value)
    if os.name!='nt':return Path(path)
    path=os.path.abspath(path)
    if path.startswith('\\\\?\\'):return Path(path)
    if path.startswith('\\\\.\\'):raise ValueError('Device paths are not supported')
    return Path('\\\\?\\UNC\\'+path[2:] if path.startswith('\\\\') else '\\\\?\\'+path)


class PrivacyError(ValueError):
    """Input, authentication, transport, or completion validation failed."""


def size_guard(size, maximum=MAX_BYTES):
    if type(size) is not int or not 0 <= size <= maximum:
        raise PrivacyError('Input exceeds the configured work limit')
    return size


def bucket_cells(size):
    size_guard(size)
    needed = max(1, (size + CELL_BYTES - 1) // CELL_BYTES)
    return 1 << (needed - 1).bit_length()


def context_hash(context):
    if not isinstance(context, bytes) or len(context) > MAX_CONTEXT:
        raise ValueError('Context must be at most 1024 bytes')
    return hashlib.sha256(context).digest()


def finite_number(value, name, lower, upper):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(name + ' must be a finite number')
    if not math.isfinite(value) or not lower <= value <= upper:
        raise ValueError(name + ' is outside the allowed range')
    return float(value)


def read_exact(source, length):
    parts = []
    remaining = length
    while remaining:
        part = source.read(remaining)
        if not part:
            raise PrivacyError('Incomplete or invalid object')
        if len(part) > remaining:
            raise PrivacyError('Invalid stream reader')
        parts.append(part)
        remaining -= len(part)
    return b''.join(parts)


def pad_cell(data):
    if len(data) > CELL_BYTES:
        raise ValueError('Cell payload is too large')
    return data + os.urandom(CELL_BYTES - len(data))


def regular_snapshot(handle):
    info = os.fstat(handle.fileno())
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('A regular input file is required')
    size_guard(info.st_size)
    return info.st_size, info.st_mtime_ns, info.st_dev, info.st_ino


def assert_snapshot(handle, expected):
    if regular_snapshot(handle) != expected:
        raise PrivacyError('Input changed during processing')


@contextmanager
def private_output(destination,journal=None):
    """Stage in the destination directory; publish only after full validation.

    POSIX mode is 0600. Windows inherits the parent directory's ACL. No erasure
    or full filesystem crash-durability guarantee is made.
    """
    if journal is not None:
        with journal.staged_output(destination,overwrite=False) as writer:yield writer
        return
    destination = io_path(destination)
    if destination.exists():
        raise FileExistsError('Output already exists')
    fd, temporary = tempfile.mkstemp(prefix='.privacy-', suffix='.tmp', dir=destination.parent)
    temporary = Path(temporary)
    try:
        with os.fdopen(fd, 'w+b') as handle:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == 'nt':
            os.rename(temporary, destination)  # Windows refuses an existing target.
        else:
            os.link(temporary, destination)  # Atomic no-overwrite on POSIX.
            temporary.unlink()
    finally:
        if temporary.exists():
            temporary.unlink()


class Pacer:
    """Minimum spacing between application writes, with no catch-up bursts."""
    def __init__(self, interval_seconds=0.01, clock=time.monotonic, sleeper=time.sleep):
        self.interval = finite_number(interval_seconds, 'interval_seconds', 0, 1)
        self.clock, self.sleeper = clock, sleeper
        self.next_time = None

    def send(self, writer, data):
        if self.next_time is not None:
            wait = self.next_time - self.clock()
            if wait > 0:
                self.sleeper(wait)
        started = self.clock()
        writer(data)
        self.next_time = self.clock() + self.interval
        return {'time_monotonic': started, 'bytes': len(data)}
