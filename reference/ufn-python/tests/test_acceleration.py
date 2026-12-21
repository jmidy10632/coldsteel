# SPDX-License-Identifier: Apache-2.0
"""Public-fixture functional checks for native/GPU authenticated storage."""
import argparse,hashlib,json,subprocess,sys,tempfile,time,unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from coldsteel_ufn import Backend,COLDSTEELUFN,SIV,InvalidCiphertext
from coldsteel_ufn.native import NativeCipher,NativeError
from coldsteel_ufn.opencl import OpenCLGPU
from coldsteel_ufn.modes import _CMAC
from coldsteel_ufn.storage import encrypt_file,decrypt_file,seal_sector,open_sector,HEADER

def fixture(label,n):return hashlib.shake_256(b'COLDSTEEL-public-acceleration/'+label).digest(n)
def source_hashes():
    files=list((ROOT/'coldsteel_ufn').glob('*.py'))+list((ROOT/'native').glob('*.c'))
    files += [ROOT/'coldsteel_ufn/coldsteel.cl',Path(__file__),ROOT/'native/build_native.py',
              ROOT/'native/bin/coldsteel_native.dll',ROOT/'native/bin/coldsteel_native.build.json']
    return {p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)}

class AccelerationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=bytes(range(32));cls.volume=bytes(range(16))
        cls.work=Path.cwd()/'work/coldsteel-software-v0.2'
        cls.work.mkdir(parents=True,exist_ok=True)
        cls.temp=tempfile.TemporaryDirectory(prefix='functional-',dir=cls.work)
        cls.folder=Path(cls.temp.name).resolve()
        assert cls.folder.is_relative_to(cls.work.resolve())
        cls.gpu_metadata={}
    @classmethod
    def tearDownClass(cls):
        assert cls.folder.is_relative_to(cls.work.resolve()) and cls.folder!=cls.work.resolve()
        cls.temp.cleanup()
    def test_01_native_vectors_batches_and_cmac(self):
        vectors=json.loads((ROOT/'tests/vectors.json').read_text())['block_vectors']
        for vector in vectors:
            key=bytes.fromhex(vector['key_hex']);p=bytes.fromhex(vector['plaintext_hex'])
            with NativeCipher(key) as cipher:
                self.assertEqual(cipher.encrypt_block(p).hex(),vector['ciphertext_hex'])
                self.assertEqual(cipher.decrypt_block(bytes.fromhex(vector['ciphertext_hex'])),p)
        for key in (bytes(32),bytes([255])*32,self.key):
            oracle=COLDSTEELUFN(key)
            with NativeCipher(key) as cipher,OpenCLGPU(key) as gpu:
                type(self).gpu_metadata=gpu.metadata
                for n in (0,1,2,7,129,257):
                    data=fixture(f'blocks-{n}'.encode(),n*16)
                    expected=b''.join(oracle.encrypt_block(data[i:i+16]) for i in range(0,len(data),16))
                    self.assertEqual(cipher.encrypt_blocks(data),expected)
                    self.assertEqual(gpu.encrypt_blocks(data),expected)
                    self.assertEqual(cipher.decrypt_blocks(expected),data)
                    arbitrary=fixture(f'arbitrary-{n}'.encode(),n*16)
                    self.assertEqual(cipher.decrypt_blocks(arbitrary),gpu.decrypt_blocks(arbitrary))
                for n in (0,1,15,16,17,31,32,33,511,512):
                    data=fixture(f'cmac-{n}'.encode(),n)
                    self.assertEqual(cipher.cmac_digest(data),_CMAC(oracle.encrypt_block).digest(data))
                for bad in (b'x',bytes(17)):
                    with self.assertRaises(ValueError):cipher.encrypt_blocks(bad)
            with self.assertRaises(NativeError):cipher.encrypt_block(bytes(16))
    def test_02_authenticated_records_all_backends(self):
        with Backend('native') as native,Backend('gpu') as gpu:
            for n in (0,1,15,16,17,511,512,4096,65536):
                data=fixture(f'record-{n}'.encode(),n);aad=(b'context',bytes(range(31)))
                with SIV(self.key,context=b'fixture') as oracle:
                    expected=oracle.seal(data,aad)
                for backend in (native,gpu):
                    with SIV(self.key,context=b'fixture',backend=backend) as cipher:
                        self.assertEqual(cipher.seal(data,aad),expected)
                        self.assertEqual(cipher.open(expected,aad),data)
                        for pos in (0,15,len(expected)-1):
                            bad=bytearray(expected);bad[pos]^=1
                            with self.assertRaises(InvalidCiphertext):cipher.open(bad,aad)
                        with self.assertRaises(InvalidCiphertext):cipher.open(expected,(b'wrong',))
                    with self.assertRaises(RuntimeError):cipher.seal(data,aad)
            self.assertGreater(gpu.stats['gpu_blocks'],0)
            self.assertFalse(gpu.stats['cpu_fallback'])
    def test_03_file_cross_backend_and_formats(self):
        with Backend('native') as native,Backend('gpu') as gpu:
            for n in (0,1,4096,4097,8193):
                source=self.folder/f'file-{n}.bin';source.write_bytes(fixture(f'file-{n}'.encode(),n))
                outputs=[]
                for label,backend in (('python','python'),('native',native),('gpu',gpu)):
                    dest=self.folder/f'file-{n}-{label}.cs'
                    with patch('coldsteel_ufn.storage.os.urandom',lambda count:bytes(range(count))):
                        encrypt_file(source,dest,self.key,backend=backend)
                    outputs.append(dest)
                self.assertEqual(outputs[0].read_bytes(),outputs[1].read_bytes())
                self.assertEqual(outputs[0].read_bytes(),outputs[2].read_bytes())
                for producer,encoded in enumerate(outputs):
                    for label,backend in (('python','python'),('native',native),('gpu',gpu)):
                        dest=self.folder/f'restored-{n}-{producer}-{label}.bin'
                        decrypt_file(encoded,dest,self.key,backend=backend)
                        self.assertEqual(dest.read_bytes(),source.read_bytes())
            for chunk in (16384,65536):
                source=self.folder/f'chunk-{chunk}.bin';source.write_bytes(fixture(b'large-file',chunk+1))
                enc=[]
                for label,backend in (('native',native),('gpu',gpu)):
                    dest=self.folder/f'chunk-{chunk}-{label}.cs'
                    with patch('coldsteel_ufn.storage.os.urandom',lambda count:bytes(range(count))):
                        encrypt_file(source,dest,self.key,chunk_size=chunk,backend=backend)
                    enc.append(dest)
                self.assertEqual(enc[0].read_bytes(),enc[1].read_bytes())
                restored=self.folder/f'chunk-{chunk}-restored.bin'
                decrypt_file(enc[0],restored,self.key,backend=gpu)
                self.assertEqual(restored.read_bytes(),source.read_bytes())
    def test_04_file_tamper_never_publishes(self):
        source=self.folder/'tamper-source.bin';source.write_bytes(fixture(b'tamper',8193))
        encoded=self.folder/'tamper-source.cs';encrypt_file(source,encoded,self.key,backend='native')
        original=encoded.read_bytes();start=HEADER.size+16
        mutations=[]
        for pos in (0,HEADER.size,start,start+16,len(original)-1):
            bad=bytearray(original);bad[pos]^=1;mutations.append(bytes(bad))
        mutations += [original[:-1],original+b'x',original[:start]+original[start+4112:start+8224]+original[start:start+4112]+original[start+8224:]]
        for backend in ('native','gpu'):
            for i,data in enumerate(mutations):
                broken=self.folder/f'tampered-{backend}-{i}.cs';broken.write_bytes(data)
                dest=self.folder/f'denied-{backend}-{i}.bin'
                with self.assertRaises(InvalidCiphertext):decrypt_file(broken,dest,self.key,backend=backend)
                self.assertFalse(dest.exists());self.assertFalse(list(self.folder.glob('.coldsteel-*.tmp')))
                dest.write_bytes(b'keep existing')
                with self.assertRaises(InvalidCiphertext):decrypt_file(broken,dest,self.key,overwrite=True,backend=backend)
                self.assertEqual(dest.read_bytes(),b'keep existing')
            with self.assertRaises(InvalidCiphertext):decrypt_file(encoded,self.folder/f'wrong-key-{backend}',bytes(32),backend=backend)
    def test_05_sector_context_and_interoperability(self):
        for size in (512,4096):
            data=fixture(f'sector-{size}'.encode(),size)
            expected=seal_sector(self.key,self.volume,7,9,data)
            for producer in ('native','gpu'):
                encoded=seal_sector(self.key,self.volume,7,9,data,backend=producer)
                self.assertEqual(encoded,expected)
                for consumer in ('python','native','gpu'):
                    self.assertEqual(open_sector(self.key,self.volume,7,9,encoded,backend=consumer),data)
                for consumer in ('native','gpu'):
                    for volume,lba,generation,record,key in (
                        (bytes(16),7,9,encoded,self.key),(self.volume,8,9,encoded,self.key),
                        (self.volume,7,10,encoded,self.key),(self.volume,7,9,encoded,bytes(32)),
                        (self.volume,7,9,encoded[:-1],self.key),
                        (self.volume,7,9,encoded[:-1]+bytes([encoded[-1]^1]),self.key)):
                        with self.assertRaises(InvalidCiphertext):open_sector(key,volume,lba,generation,record,backend=consumer)
    def test_06_accelerator_failure_has_no_fallback_or_output(self):
        source=self.folder/'device-failure.bin';source.write_bytes(fixture(b'failure',512))
        encoded=self.folder/'device-failure.cs';encrypt_file(source,encoded,self.key,backend='native')
        for decrypt in (False,True):
            with Backend('gpu') as backend:
                # Initialize the actual GPU, then inject an execution failure.
                seal_sector(self.key,self.volume,1,1,bytes(512),backend=backend)
                def fail(_):raise RuntimeError('Injected GPU execution failure')
                backend._gpu.encrypt_blocks=fail
                destination=self.folder/f'device-failure-result-{decrypt}.bin'
                destination.write_bytes(b'existing destination')
                with self.assertRaises(RuntimeError):
                    if decrypt:decrypt_file(encoded,destination,self.key,overwrite=True,backend=backend)
                    else:encrypt_file(source,destination,self.key,overwrite=True,backend=backend)
                self.assertTrue(backend.closed);self.assertFalse(backend.stats['cpu_fallback'])
                self.assertEqual(destination.read_bytes(),b'existing destination')
                self.assertFalse(list(self.folder.glob('.coldsteel-*.tmp')))
    def test_07_cli_opt_in_and_lifecycle(self):
        keyfile=self.folder/'public-fixture.key';keyfile.write_bytes(self.key)
        source=self.folder/'cli.bin';source.write_bytes(fixture(b'cli',17))
        base=[sys.executable,'-B',str(ROOT/'run.py')]
        for backend in ('native','gpu'):
            encoded=self.folder/f'cli-{backend}.cs';restored=self.folder/f'cli-{backend}.bin'
            for args in (["encrypt",'--key-file',str(keyfile),'--backend',backend,str(source),str(encoded)],
                         ["decrypt",'--key-file',str(keyfile),'--backend',backend,str(encoded),str(restored)]):
                result=subprocess.run(base+args,capture_output=True,text=True)
                self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(restored.read_bytes(),source.read_bytes())
            result=subprocess.run(base+['block-encrypt','--key-file',str(keyfile),'--backend',backend,'00'*16],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout.strip(),COLDSTEELUFN(self.key).encrypt_block(bytes(16)).hex())
        backend=Backend('native');backend.close()
        with self.assertRaises(RuntimeError):seal_sector(self.key,self.volume,0,0,bytes(512),backend=backend)
        with self.assertRaises(ValueError):Backend('unknown')
    def test_08_python_thread_compatibility_and_accelerated_ownership(self):
        with SIV(self.key) as cipher,ThreadPoolExecutor(max_workers=2) as pool:
            expected=cipher.seal(b'public fixture',(b'context',))
            jobs=[pool.submit(cipher.seal,b'public fixture',(b'context',)) for _ in range(4)]
            self.assertTrue(all(job.result()==expected for job in jobs))
        for name in ('native','gpu'):
            with Backend(name) as backend,ThreadPoolExecutor(max_workers=1) as pool:
                job=pool.submit(seal_sector,self.key,self.volume,0,0,bytes(512),backend=backend)
                with self.assertRaises(RuntimeError):job.result()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args()
    if args.report.exists():raise FileExistsError(args.report)
    start=time.perf_counter()
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(AccelerationTests))
    record=dict(tests_run=result.testsRun,failures=len(result.failures),errors=len(result.errors),passed=result.wasSuccessful(),
                elapsed_seconds=time.perf_counter()-start,source_sha256=source_hashes(),device=AccelerationTests.gpu_metadata,
                public_fixtures_only=True,cryptanalysis_performed=False,security_margin_established=False,
                checks=['Native fixed vectors, batches, raw decryption and native CMAC versus CPU/library-backed reference',
                        'Authenticated record equality, boundary lengths through 64 KiB and tamper rejection',
                        'Cross-backend files including all chunk sizes and staged verified output',
                        'Sector generation/address/volume/key/tag binding and interoperability',
                        'Injected GPU failure does not retry or publish output; explicit CLI selection'])
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('x',encoding='utf-8',newline='\n') as f:json.dump(record,f,indent=2);f.write('\n')
    return 0 if result.wasSuccessful() else 1
if __name__=='__main__':raise SystemExit(main())
