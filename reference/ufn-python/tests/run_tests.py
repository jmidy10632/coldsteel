"""Meaningful reference validation; all keys and inputs here are public fixtures."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))

from Crypto.Cipher import AES
from Crypto.Hash import CMAC,KMAC256
from coldsteel_ufn import COLDSTEELUFN,SIV,InvalidCiphertext
from coldsteel_ufn.core import DESCRIPTOR
from coldsteel_ufn.modes import _CMAC,_SIVCore
from coldsteel_ufn.storage import HEADER,encrypt_file,decrypt_file,seal_sector,open_sector,_staged_output
from independent import sponge,kmac256,encrypt_reference

WORK = Path.cwd()/'work'/'coldsteel-ufn-tests'


class ReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        WORK.mkdir(parents=True,exist_ok=True)
        cls.temporary = tempfile.TemporaryDirectory(prefix='case-',dir=WORK)
        cls.folder = Path(cls.temporary.name).resolve()
        assert cls.folder.is_relative_to(WORK.resolve())
        cls.key = bytes(range(32))
    @classmethod
    def tearDownClass(cls):
        assert cls.folder.is_relative_to(WORK.resolve()) and cls.folder != WORK.resolve()
        cls.temporary.cleanup()

    def test_01_independent_shake_and_nist_kmac(self):
        for value in (b'',b'abc',bytes(range(256))):
            self.assertEqual(sponge(value,200,0x1f),hashlib.shake_256(value).digest(200))
        key = bytes(range(0x40,0x60))
        expected = bytes.fromhex('20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f'
                                 '69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd')
        self.assertEqual(kmac256(key,bytes(range(4)),b'My Tagged Application',64),expected)
        self.assertEqual(KMAC256.new(key=key,data=bytes(range(4)),custom=b'My Tagged Application',mac_len=64).digest(),expected)

    def test_02_complete_independent_ufn_vectors(self):
        data = json.loads((ROOT/'tests/vectors.json').read_text())
        for row in data['block_vectors']:
            key,plaintext = bytes.fromhex(row['key_hex']),bytes.fromhex(row['plaintext_hex'])
            expected,trace = encrypt_reference(key,plaintext)
            self.assertEqual(trace,row['trace'])
            self.assertEqual(expected.hex(),row['ciphertext_hex'])
            cipher = COLDSTEELUFN(key)
            self.assertEqual(cipher.encrypt_block(plaintext),expected)
            self.assertEqual(cipher.decrypt_block(expected),plaintext)

    def test_03_inputs_and_fixed_profile(self):
        for length in (0,16,31,33):
            with self.assertRaises(ValueError):COLDSTEELUFN(bytes(length))
        with self.assertRaises(TypeError):COLDSTEELUFN('x'*32)
        cipher = COLDSTEELUFN(self.key)
        for length in (0,15,17):
            with self.assertRaises(ValueError):cipher.encrypt_block(bytes(length))
            with self.assertRaises(ValueError):cipher.decrypt_block(bytes(length))
        self.assertEqual(len(cipher._function_key),32)
        self.assertEqual(DESCRIPTOR.hex(),'000100800100003000500040')

    def test_04_cmac_and_siv_aes_controls(self):
        first = bytes.fromhex('fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0')
        second = bytes.fromhex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff')
        a = AES.new(first,AES.MODE_ECB).encrypt
        b = AES.new(second,AES.MODE_ECB).encrypt
        for length in (0,1,15,16,17,32,47):
            text = bytes(range(length))
            self.assertEqual(_CMAC(a).digest(text),CMAC.new(first,msg=text,ciphermod=AES).digest())
        aad = bytes.fromhex('101112131415161718191a1b1c1d1e1f2021222324252627')
        plaintext = bytes.fromhex('112233445566778899aabbccddee')
        expected = bytes.fromhex('85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c')
        core = _SIVCore(a,b)
        self.assertEqual(core.seal(plaintext,(aad,)),expected)
        self.assertEqual(core.open(expected,(aad,)),plaintext)
        for length in (0,1,16,17,33):
            text = bytes(range(length))
            reference = AES.new(first+second,AES.MODE_SIV)
            reference.update(aad)
            ciphertext,tag = reference.encrypt_and_digest(text)
            self.assertEqual(core.seal(text,(aad,)),tag+ciphertext)

    def test_05_authenticated_ufn_records(self):
        context = SIV(self.key,b'public record test')
        for length in (0,1,15,16,17,65):
            plaintext = bytes(range(length))
            encoded = context.seal(plaintext,(b'header',b'index0'))
            self.assertEqual(context.open(encoded,(b'header',b'index0')),plaintext)
            self.assertEqual(encoded,context.seal(plaintext,(b'header',b'index0')))
        encoded = context.seal(b'authenticated payload',(b'header',))
        for index in (0,15,16,len(encoded)-1):
            bad = bytearray(encoded);bad[index] ^= 1
            with self.assertRaises(InvalidCiphertext):context.open(bad,(b'header',))
        with self.assertRaises(InvalidCiphertext):context.open(encoded,(b'other header',))
        with self.assertRaises(InvalidCiphertext):SIV(bytes(32),b'public record test').open(encoded,(b'header',))
        with self.assertRaises(InvalidCiphertext):SIV(self.key,b'other context').open(encoded,(b'header',))
        with self.assertRaises(ValueError):context.seal(bytes(65537))
        with self.assertRaises(ValueError):context.seal(b'',(b'',)*127)

    def test_06_file_authentication_and_release(self):
        source = self.folder/'source.bin'
        encoded = self.folder/'encrypted.cs'
        result = self.folder/'restored.bin'
        plain = bytes(range(256))*32+b'x'  # two full records plus a partial one
        source.write_bytes(plain)
        encrypt_file(source,encoded,self.key)
        decrypt_file(encoded,result,self.key)
        self.assertEqual(result.read_bytes(),plain)
        data = encoded.read_bytes()
        mutations = []
        # Late failures exercise cleanup after earlier authenticated records.
        for index in (0,HEADER.size,HEADER.size+16,HEADER.size+16+(4096+16),len(data)-1):
            bad = bytearray(data);bad[index] ^= 1;mutations.append(bytes(bad))
        mutations += [data[:-1],data+b'extra']
        start = HEADER.size+16
        a,b = data[start:start+4112],data[start+4112:start+8224]
        mutations.append(data[:start]+b+a+data[start+8224:])
        for i,bad in enumerate(mutations):
            broken = self.folder/f'broken-{i}.cs'
            destination = self.folder/f'refused-{i}.bin'
            broken.write_bytes(bad)
            with self.assertRaises(InvalidCiphertext):decrypt_file(broken,destination,self.key)
            self.assertFalse(destination.exists())
            self.assertFalse(list(self.folder.glob('.coldsteel-*.tmp')))
        with self.assertRaises(InvalidCiphertext):decrypt_file(encoded,self.folder/'wrong-key.bin',bytes(32))
        with self.assertRaises(FileExistsError):decrypt_file(encoded,result,self.key)
        unchanged = result.read_bytes()
        with self.assertRaises(InvalidCiphertext):decrypt_file(self.folder/'broken-4.cs',result,self.key,overwrite=True)
        self.assertEqual(result.read_bytes(),unchanged)
        with self.assertRaises(ValueError):encrypt_file(source,source,self.key,overwrite=True)

    def test_07_empty_file(self):
        source = self.folder/'empty.bin';source.write_bytes(b'')
        encoded = self.folder/'empty.cs';result = self.folder/'empty-restored.bin'
        encrypt_file(source,encoded,self.key)
        decrypt_file(encoded,result,self.key)
        self.assertEqual(result.read_bytes(),b'')
        self.assertEqual(encoded.stat().st_size,HEADER.size+32)

    def test_08_sector_context_and_generation(self):
        volume = bytes(range(16))
        for size in (512,4096):
            plaintext = bytes(range(256))*(size//256)
            encoded = seal_sector(self.key,volume,7,9,plaintext)
            self.assertEqual(len(encoded),size+24)
            self.assertEqual(open_sector(self.key,volume,7,9,encoded),plaintext)
            with self.assertRaises(InvalidCiphertext):open_sector(self.key,volume,8,9,encoded)
            with self.assertRaises(InvalidCiphertext):open_sector(self.key,volume,7,10,encoded)
            with self.assertRaises(InvalidCiphertext):open_sector(self.key,bytes(16),7,9,encoded)
            damaged = bytearray(encoded);damaged[-1] ^= 1
            with self.assertRaises(InvalidCiphertext):open_sector(self.key,volume,7,9,damaged)
        with self.assertRaises(ValueError):seal_sector(self.key,volume,7,9,bytes(513))

    def test_09_cli_key_and_block(self):
        keyfile = self.folder/'generated.key'
        base = [sys.executable,str(ROOT/'run.py')]
        generated = subprocess.run(base+['keygen',str(keyfile)],capture_output=True,text=True,check=True)
        self.assertEqual(keyfile.stat().st_size,32)
        refused = subprocess.run(base+['keygen',str(keyfile)],capture_output=True,text=True)
        self.assertEqual(refused.returncode,1)
        encrypted = subprocess.run(base+['block-encrypt','--key-file',str(keyfile),'00'*16],capture_output=True,text=True,check=True)
        decrypted = subprocess.run(base+['block-decrypt','--key-file',str(keyfile),encrypted.stdout.strip()],capture_output=True,text=True,check=True)
        self.assertEqual(decrypted.stdout.strip(),'00'*16)

    def test_10_staged_publication_refuses_raced_destination(self):
        destination = self.folder/'created-during-staging.bin'
        with self.assertRaises(FileExistsError):
            with _staged_output(destination,False) as staged:
                staged.write(b'pending output')
                # Simulate a competing writer after the initial existence
                # check but before publication. Its data must survive.
                destination.write_bytes(b'other writer')
        self.assertEqual(destination.read_bytes(),b'other writer')
        self.assertFalse(list(self.folder.glob('.coldsteel-*.tmp')))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--work-dir',type=Path)
    parser.add_argument('--report',type=Path,default=ROOT/'tests/validation.json')
    args = parser.parse_args()
    global WORK
    if args.work_dir:
        WORK = args.work_dir.resolve()
    start = time.perf_counter()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ReferenceTests))
    report = {'profile':'COLDSTEEL-UFN-128-256-48-80-R64-v1','tests_run':result.testsRun,
              'failures':len(result.failures),'errors':len(result.errors),'passed':result.wasSuccessful(),
              'elapsed_seconds':round(time.perf_counter()-start,3),
              'checks':['Pure Python Keccak/SHAKE and NIST KMAC256 sample 4',
                        'Three full 64-round vectors independently recomputed, including selected round states',
                        'CMAC against independent AES CMAC and RFC5297/AES-SIV controls',
                        'UFN record tamper/context/key failure, file completion/reordering/truncation and staged release',
                        '512/4096-byte sectors, context/generation checks and CLI',
                        'No-overwrite publication refuses a destination created during staging'],
              'source_sha256':{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
                               for p in sorted(ROOT.rglob('*.py')) if '__pycache__' not in p.parts},
              'limitations':'Functional/internal validation only; no independent cryptanalysis, constant-time proof, masking, quantum margin or production approval'}
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(report,indent=2)+'\n')
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    raise SystemExit(main())
