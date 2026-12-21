# SPDX-License-Identifier: Apache-2.0
"""Functional conformance checks for the implementation-specification appendix.

Public fixtures only. No cryptanalysis, solver search, reduced-round API or
security-strength evaluation is performed. Reports and fixtures stay external.
"""
from pathlib import Path
from datetime import datetime, timezone
from unittest.mock import patch
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    repository = Path(__file__).resolve().parents[1]
    work = args.work_dir.resolve()
    report = args.report.resolve()
    if work.is_relative_to(repository) or report.is_relative_to(repository):
        raise ValueError('Keep fixtures and reports outside the source tree')
    if work.exists() or report.exists():
        raise FileExistsError('Choose new work and report paths')
    os.umask(0o077)
    os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
    sys.dont_write_bytecode = True
    work.mkdir(parents=True, mode=0o700)
    report.parent.mkdir(parents=True, exist_ok=True)
    reference = repository/'reference/ufn-python'
    sys.path.insert(0, str(reference))
    sys.path.insert(1, str(reference/'tests'))
    from coldsteel_ufn import core, modes, storage
    from coldsteel_ufn.backends import Backend
    from independent import kmac256

    appendix = repository/'docs/implementation-specification.md'
    text = appendix.read_text(encoding='utf-8')
    match = re.search(r'<!-- implementation-constants -->\s*```json\n(.*?)\n```', text, re.S)
    if match is None:
        raise ValueError('Appendix constant table is missing')
    table = json.loads(match.group(1))
    result = dict(passed=False, scope='Functional implementation-specification conformance',
                  checked_at_utc=datetime.now(timezone.utc).isoformat(), runtime_version='0.9.3.dev1',
                  checks=[], public_fixtures_only=True, runtime_modified=False,
                  cryptanalysis_performed=False, security_proof_claimed=False)

    def checked(name, **details):
        result['checks'].append(dict(name=name, passed=True, **details))

    def refused(exception, function, *positional, **named):
        try:
            function(*positional, **named)
        except exception:
            return
        raise AssertionError('Required refusal did not occur')

    try:
        actual = dict(profile=core.PROFILE, descriptor_hex=core.DESCRIPTOR.hex(),
                      block_bytes=core.BLOCK_SIZE, key_bytes=core.KEY_SIZE, rounds=core.ROUNDS,
                      initial_branch_bytes=[6, 10], round_kmac_bytes=32,
                      schedule_custom=core.SCHEDULE_CUSTOM.decode('ascii'),
                      round_custom=core.ROUND_CUSTOM.decode('ascii'),
                      siv_custom='COLDSTEEL-UFN-SIV-keys-v1', tag_bytes=modes.TAG_SIZE,
                      max_record_bytes=modes.MAX_RECORD_BYTES, max_aad_bytes=modes.MAX_AAD_BYTES,
                      max_aad_components=126, max_context_bytes=4096,
                      file_magic=storage.MAGIC.decode('ascii'), file_struct=storage.HEADER.format,
                      file_header_bytes=storage.HEADER.size, file_version=storage.FORMAT_VERSION,
                      local_suite=storage.LOCAL_SUITE, file_custom=storage.FILE_CUSTOM.decode('ascii'),
                      file_chunk_bytes=list(storage.CHUNK_SIZES), max_file_bytes=storage.MAX_FILE_BYTES,
                      sector_custom=storage.SECTOR_CUSTOM.decode('ascii'), sector_context='sector/v1',
                      sector_plaintext_bytes=[512, 4096], sector_overhead_bytes=24,
                      max_sectors_per_batch=storage.MAX_SECTORS_PER_BATCH)
        assert set(table) == set(actual)|{'counting_sector_aad_hex', 'empty_counting_file_header_hex'}
        assert all(table[name] == value for name, value in actual.items())
        checked('Appendix parameter table matches source and specified fixture constants', fields=len(actual))

        root = bytes(range(32))
        descriptor = bytes.fromhex(table['descriptor_hex'])
        calls = []
        original_kmac = core.kmac

        def observe(key, message, custom, length=32):
            calls.append((message, custom, length))
            return original_kmac(key, message, custom, length)

        with patch.object(core, 'kmac', observe):
            cipher = core.COLDSTEELUFN(root)
            cipher.encrypt_block(bytes(16))
        assert len(calls) == 65
        assert calls[0] == (descriptor, table['schedule_custom'].encode(), 32)
        for r, (message, custom, length) in enumerate(calls[1:]):
            left, right = (6, 10) if r % 2 == 0 else (10, 6)
            prefix = descriptor+struct.pack('>3H', r, 8*right, 8*left)
            assert message.startswith(prefix) and len(message) == len(prefix)+right
            assert custom == table['round_custom'].encode() and length == 32
        checked('Operative-key and all fixed-round KMAC input/output widths', rounds_checked=64)

        context = b'appendix public context'
        encoded = descriptor+len(context).to_bytes(4, 'big')+context
        expected_mac = kmac256(root, b'MAC\x00'+encoded, table['siv_custom'].encode())
        expected_ctr = kmac256(root, b'CTR\x00'+encoded, table['siv_custom'].encode())
        seen = []
        original_ciphers = Backend.ciphers

        def capture(instance, mac, ctr):
            seen.append((mac, ctr))
            return original_ciphers(instance, mac, ctr)

        with patch.object(Backend, 'ciphers', capture):
            with modes.SIV(root, context) as record:
                assert record.open(record.seal(b'public payload', (b'header',)), (b'header',)) == b'public payload'
        assert seen == [(expected_mac, expected_ctr)]
        checked('MAC/CTR labels, explicit NUL and context length encoding match independent KMAC')

        doubles = [(0, 0), (1 << 127, 0x87), ((1 << 127)-1, (1 << 128)-2),
                   ((1 << 128)-1, (1 << 128)-0x87)]
        for value, expected in doubles:
            assert modes.double(value.to_bytes(16, 'big')) == expected.to_bytes(16, 'big')
        checked('Doubling byte order and top-bit reduction cases', cases=len(doubles))

        assert len(modes._SIVCore._aad((b'',)*126)) == 126
        refused(ValueError, modes._SIVCore._aad, (b'',)*127)
        assert modes._SIVCore._aad((bytes(1 << 20),)) == (bytes(1 << 20),)
        refused(ValueError, modes._SIVCore._aad, (bytes((1 << 20)+1),))
        with modes.SIV(root, bytes(4096)) as record:
            refused(ValueError, record.seal, bytes(65537))
        refused(ValueError, modes.SIV, root, bytes(4097))
        for bad_lba, bad_generation in ((True, 19), (17, True), (1 << 64, 19), (17, -1)):
            refused(ValueError, storage._sector_context, root, bytes(16), bad_lba, bad_generation, 512)
        checked('Context/AAD/record guards and strict unsigned sector fields')

        vectors = json.loads((reference/'tests/vectors.json').read_text(encoding='utf-8'))
        assert len(vectors['block_vectors']) == 3
        for row in vectors['block_vectors']:
            assert '`'+row['ciphertext_hex']+'`' in text
        vector_report = work/'reference-tests.json'
        run = subprocess.run([sys.executable, '-B', str(reference/'tests/run_tests.py'),
                              '--work-dir', str(work/'reference-fixtures'), '--report', str(vector_report)],
                             capture_output=True, text=True, timeout=240)
        (work/'reference.stdout.txt').write_text(run.stdout, encoding='utf-8')
        (work/'reference.stderr.txt').write_text(run.stderr, encoding='utf-8')
        assert run.returncode == 0, 'Reference suite failed; inspect external stderr record'
        reference_result = json.loads(vector_report.read_text(encoding='utf-8'))
        assert reference_result['passed'] and reference_result['tests_run'] == 10
        checked('Published vectors and independent oracle/reference suite', reference_groups=10,
                complete_block_vectors=3, selected_round_states=sum(len(v['trace']) for v in vectors['block_vectors']),
                includes_cmac_padding_and_siv_controls=True)

        stored = json.loads((reference/'tests/storage-vectors-v0.2.json').read_text(encoding='utf-8'))
        key, volume = bytes.fromhex(stored['key_hex']), bytes.fromhex(stored['volume_hex'])
        for row in stored['sectors']:
            original = bytes.fromhex(row['record_hex'])
            assert len(original) == row['size']+24
            assert original[:8] == row['generation'].to_bytes(8, 'big')
            plain = storage.open_sector(key, volume, row['lba'], row['generation'], original)
            assert hashlib.sha256(plain).hexdigest() == row['plaintext_sha256']
            assert storage.seal_sector(key, volume, row['lba'], row['generation'], plain) == original
            ctx, aad = storage._sector_context(key, volume, row['lba'], row['generation'], row['size'])
            try:
                expected = bytes.fromhex(table['counting_sector_aad_hex'])
                expected = expected[:-4]+row['size'].to_bytes(4, 'big')
                assert aad == expected and len(aad) == 48
            finally:
                ctx.close()
        checked('Historical 512/4096 sector byte encodings and appendix AAD', sector_vectors=2)

        encoded_file = bytes.fromhex(stored['file']['ciphertext_hex'])
        source, plaintext, reproduced = work/'public-file.cipher', work/'public-file.plain', work/'public-file.reproduced'
        source.write_bytes(encoded_file)
        storage.decrypt_file(source, plaintext, key)
        info = stored['file']
        assert plaintext.stat().st_size == info['plaintext_bytes']
        assert digest(plaintext) == info['plaintext_sha256']
        file_id = bytes.fromhex(info['file_id_hex'])
        urandom = storage.os.urandom

        def fixed_id(length):
            return file_id if length == 16 else urandom(length)

        with patch.object(storage.os, 'urandom', fixed_id):
            storage.encrypt_file(plaintext, reproduced, key, chunk_size=info['chunk_size'])
        assert reproduced.read_bytes() == encoded_file
        count = (info['plaintext_bytes']+info['chunk_size']-1)//info['chunk_size']
        assert len(encoded_file) == info['plaintext_bytes']+72+16*count
        empty, sealed_empty = work/'public-empty', work/'public-empty.cipher'
        empty.write_bytes(b'')
        with patch.object(storage.os, 'urandom', fixed_id):
            storage.encrypt_file(empty, sealed_empty, key)
        assert sealed_empty.stat().st_size == 72
        assert sealed_empty.read_bytes()[:40].hex() == table['empty_counting_file_header_hex']
        checked('Historical deterministic file, empty header and length equation', historical_plaintext_bytes=4097,
                historical_encoded_bytes=len(encoded_file), empty_encoded_bytes=72)

        sources = [reference/'coldsteel_ufn/core.py', reference/'coldsteel_ufn/modes.py',
                   reference/'coldsteel_ufn/storage.py', reference/'tests/independent.py',
                   reference/'tests/run_tests.py', reference/'tests/vectors.json',
                   reference/'tests/storage-vectors-v0.2.json', appendix, Path(__file__).resolve()]
        result['source_bindings'] = [dict(path=p.relative_to(repository).as_posix(), sha256=digest(p)) for p in sources]
        result['section_bindings'] = [dict(sections='2-3', source='reference/ufn-python/coldsteel_ufn/core.py'),
                                      dict(sections='4-6', source='reference/ufn-python/coldsteel_ufn/modes.py'),
                                      dict(sections='7-9', source='reference/ufn-python/coldsteel_ufn/storage.py'),
                                      dict(sections='10-11', source='reference/ufn-python/tests/run_tests.py')]
        result['passed'] = True
    finally:
        with report.open('x', encoding='utf-8') as handle:
            json.dump(result, handle, indent=2)
            handle.write('\n')
    print('IMPLEMENTATION SPECIFICATION VERIFIED: '+str(len(result['checks']))+' check groups')


if __name__ == '__main__':
    main()
