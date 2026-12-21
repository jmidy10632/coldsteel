"""Small local reference benchmark; not a constant-time or hardware assessment."""
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import Crypto
from coldsteel_ufn import COLDSTEELUFN,SIV


def main():
    key = bytes(range(32))
    start = time.perf_counter()
    cipher = COLDSTEELUFN(key)
    setup = time.perf_counter()-start
    plain = bytes(range(16))
    blocks = []
    for _ in range(5):
        start = time.perf_counter()
        for _ in range(64):
            cipher.encrypt_block(plain)
        blocks.append((time.perf_counter()-start)/64)
    context = SIV(key,b'benchmark')
    payload = bytes(range(256))*16
    times = []
    for _ in range(3):
        start = time.perf_counter()
        encoded = context.seal(payload,(b'public header',))
        times.append(time.perf_counter()-start)
        assert context.open(encoded,(b'public header',)) == payload
    result = {'profile':cipher.profile,'python':platform.python_version(),'pycryptodome':Crypto.__version__,
              'cpu_environment_label':os.environ.get('PROCESSOR_IDENTIFIER','unavailable'),
              'primitive_key_setup_seconds':setup,'median_encrypt_microseconds_per_block':statistics.median(blocks)*1e6,
              'median_raw_encrypt_bytes_per_second':16/statistics.median(blocks),
              'median_4096byte_record_seal_seconds':statistics.median(times),
              'median_record_payload_bytes_per_second':len(payload)/statistics.median(times),
              'sample_scope':'Five batches of 64 blocks; three authenticated 4096-byte records; no throughput targets approved',
              'limitations':'Python reference with uncached KMAC per round; no protected implementation, FPGA timing or production benchmark',
              'core_sha256':hashlib.sha256((ROOT/'coldsteel_ufn/core.py').read_bytes()).hexdigest()}
    (ROOT/'tests/benchmark.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))


if __name__ == '__main__':
    main()
