# SPDX-License-Identifier: Apache-2.0
"""In-order batch submission, argument reuse and event cleanup checks."""
from datetime import datetime, timezone
from pathlib import Path
import argparse
import json
import time
import unittest
from unittest.mock import patch

from performance_support import KEY, REFERENCE, fixture, metadata, sha
from coldsteel_ufn.native import NativeCipher
from coldsteel_ufn.opencl import OpenCLGPU, OpenCLError


class DispatchTests(unittest.TestCase):
    def test_01_in_order_events_and_argument_reuse_keep_keys_independent(self):
        rows = [(fixture(b'key-' + bytes([i]), 32), fixture(bytes([i]), 512)) for i in range(3)]
        expected = []
        for key, data in rows:
            with NativeCipher(key) as cipher:
                expected.append(cipher.encrypt_blocks(data))
        with OpenCLGPU(KEY) as gpu:
            counts = dict(arguments=0, waits=0, releases=0)
            original_arg = gpu.cl.clSetKernelArg
            original_wait = gpu.cl.clWaitForEvents
            original_release = gpu.cl.clReleaseEvent
            def argument(*args):
                counts['arguments'] += 1
                return original_arg(*args)
            def wait(*args):
                counts['waits'] += 1
                return original_wait(*args)
            def release(*args):
                counts['releases'] += 1
                return original_release(*args)
            with patch.object(gpu.cl, 'clSetKernelArg', argument), patch.object(gpu.cl, 'clWaitForEvents', wait), patch.object(gpu.cl, 'clReleaseEvent', release):
                self.assertEqual(gpu.encrypt_independent(rows), expected)
                first = counts['arguments']
                self.assertEqual(first, 9)
                self.assertEqual(gpu.encrypt_independent(list(reversed(rows))), list(reversed(expected)))
                self.assertEqual(counts['arguments'], first)
                self.assertEqual(gpu.encrypt_independent(rows[:2]), expected[:2])
                self.assertEqual(counts['arguments'], first + 3)
                self.assertEqual(counts['waits'], 0)
                self.assertEqual(counts['releases'], 6)
            # Keys change despite unchanged shapes. Only handles/counts persist
            # in the argument cache; every batch still prepares new prefixes.
            self.assertTrue(all(value[0] in ('uint', 'buffer') for value in gpu._kernel_args.values()))
            with NativeCipher(KEY) as cipher:
                self.assertEqual(gpu.encrypt_blocks(bytes(16)), cipher.encrypt_blocks(bytes(16)))

    def test_02_partial_submission_read_profile_and_release_fail_closed(self):
        rows = [(KEY, bytes(512)), (bytes(reversed(KEY)), bytes(512))]
        for failure in ('second-enqueue', 'read', 'profile', 'release'):
            with self.subTest(failure=failure):
                gpu = OpenCLGPU(KEY)
                release_counts = []
                original_release = gpu._release_events
                def release(events):
                    release_counts.append(len(events))
                    return original_release(events)
                with patch.object(gpu, '_release_events', release):
                    if failure == 'second-enqueue':
                        original = gpu._enqueue
                        def injected(name, count, args):
                            if name == 'coldsteel_blocks_many':
                                raise OpenCLError('Injected second enqueue failure')
                            return original(name, count, args)
                        target, name, replacement = gpu, '_enqueue', injected
                    elif failure in ('read', 'profile'):
                        def injected(*args):
                            raise OpenCLError('Injected batch completion failure')
                        target, name, replacement = gpu, '_read' if failure == 'read' else '_event_seconds', injected
                    else:
                        original = gpu.cl.clReleaseEvent
                        calls = [0]
                        def injected(event):
                            status = original(event)
                            calls[0] += 1
                            return -5 if calls[0] == 1 else status
                        target, name, replacement = gpu.cl, 'clReleaseEvent', injected
                    with patch.object(target, name, replacement), self.assertRaises(OpenCLError):
                        gpu.encrypt_independent(rows)
                self.assertEqual(release_counts, [1 if failure == 'second-enqueue' else 2])
                self.assertTrue(gpu.closed)
                self.assertEqual(gpu._resources, [])
                self.assertEqual(gpu._buffers, [])
                self.assertEqual(gpu._kernel_args, {})
                self.assertEqual(gpu.cleanup_errors, [])
                if failure == 'release':
                    self.assertEqual(calls[0], 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if args.report.exists():
        raise FileExistsError(args.report)
    start = time.perf_counter()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(DispatchTests))
    report = dict(passed=result.wasSuccessful(), tests_run=result.testsRun,
        errors=len(result.errors), failures=len(result.failures), elapsed_seconds=time.perf_counter()-start,
        recorded_at_utc=datetime.now(timezone.utc).isoformat(), **metadata(),
        benchmark_source_sha256={p.relative_to(REFERENCE).as_posix():sha(p) for p in (Path(__file__), Path(__file__).with_name('performance_support.py'))})
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x', encoding='utf-8', newline='\n') as out:
        json.dump(report, out, indent=2);out.write('\n')
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
