# SPDX-License-Identifier: Apache-2.0
"""Batched native full-round adapter; pinned PyCryptodome 3.23.0 Keccak ABI."""
import ctypes as c
from functools import lru_cache
import hashlib,json,os,platform,sys
from pathlib import Path
from time import perf_counter

import Crypto
from Crypto.Hash import KMAC256
from .core import DESCRIPTOR,SCHEDULE_CUSTOM,ROUND_CUSTOM,PROFILE,require_bytes

class NativeError(RuntimeError):
    pass

def _check(status,stage):
    if status:raise NativeError(f'{stage}: native status {status}')

def _sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()

def _left(n):
    size=max(1,(n.bit_length()+7)//8)
    return bytes([size])+n.to_bytes(size,'big')
def _string(s):return _left(len(s)*8)+s
def _pad(s):
    value=_left(136)+s
    return value+bytes(-len(value)%136)

@lru_cache(maxsize=8)
def _load(library):
    architecture=platform.machine().lower()
    supported=(((os.name=='nt' or sys.platform.startswith('linux')) and architecture in ('amd64','x86_64')) or (sys.platform=='darwin' and architecture=='arm64'))
    if c.sizeof(c.c_void_p)!=8 or not supported:
        raise NativeError('Native prototype requires Windows/Linux x86-64 or Apple ARM')
    if Crypto.__version__!='3.23.0':raise NativeError('Pinned PyCryptodome 3.23.0 is required for the internal Keccak ABI')
    path=Path(library).resolve(strict=True)
    report=json.loads(path.with_suffix('.build.json').read_text(encoding='utf-8'))
    source=Path(__file__).resolve().parents[1]/'native/coldsteel_native.c'
    if report['exit_code'] or report['binary_sha256']!=_sha(path) or report['source_sha256']!=_sha(source):
        raise NativeError('Native binary/build/source mismatch')
    dll=c.CDLL(str(path),winmode=0x00001100) if os.name=='nt' else c.CDLL(str(path),mode=os.RTLD_NOW|os.RTLD_LOCAL)
    for name,args,ret in (
        ('cs_source_sha256',[],c.c_char_p),('cs_abi_version',[],c.c_uint),('cs_compiler',[],c.c_char_p),
        ('cs_path_encoding',[],c.c_uint),
        ('cs_open',[c.c_wchar_p if os.name=='nt' else c.c_char_p,c.c_void_p,c.c_size_t,c.POINTER(c.c_void_p)],c.c_int),
        ('cs_close',[c.c_void_p],None),
        ('cs_crypt',[c.c_void_p,c.c_void_p,c.c_void_p,c.c_size_t,c.c_int],c.c_int),
        ('cs_cmac',[c.c_void_p,c.c_void_p,c.c_size_t,c.c_void_p],c.c_int)):
        function=getattr(dll,name);function.argtypes=args;function.restype=ret
    if dll.cs_abi_version()!=2 or dll.cs_path_encoding()!=(16 if os.name=='nt' else 8) or dll.cs_source_sha256().decode()!=_sha(source):
        raise NativeError('Native ABI or embedded source identity mismatch')
    candidates=list((Path(Crypto.__file__).resolve().parent/'Hash').glob('_keccak.pyd' if os.name=='nt' else '_keccak*.so'))
    if len(candidates)!=1:raise NativeError('Expected one pinned Keccak library in the installed package')
    keccak=candidates[0].resolve(strict=True)
    metadata=dict(profile=PROFILE,backend='native',binary_sha256=_sha(path),source_sha256=_sha(source),
                  compiler=dll.cs_compiler().decode(),pycryptodome=Crypto.__version__,
                  keccak_binary_sha256=_sha(keccak),build_options=report['build_options'],
                  cached_kmac_prefix=True,threads=1,simd_optimization_claim=False,abi_version=2,platform=sys.platform)
    return dll,keccak,metadata

class NativeCipher:
    block_size=16
    key_size=32
    profile=PROFILE
    def __init__(self,key,*,library=None):
        key=require_bytes(key,'key',32)
        path=Path(library) if library else Path(__file__).resolve().parents[1]/('native/bin/coldsteel_native.dll' if os.name=='nt' else 'native/bin/libcoldsteel_native.dylib' if sys.platform=='darwin' else 'native/bin/libcoldsteel_native.so')
        self.dll,keccak,metadata=_load(str(path.resolve()))
        self.metadata=dict(metadata);self.handle=c.c_void_p();self.closed=False
        self.timings={}
        start=perf_counter()
        operative=KMAC256.new(key=key,data=DESCRIPTOR,custom=SCHEDULE_CUSTOM,mac_len=32).digest()
        pads=_pad(_string(b'KMAC')+_string(ROUND_CUSTOM))+_pad(_string(operative))
        buffer=c.create_string_buffer(pads)
        _check(self.dll.cs_open(str(keccak) if os.name=='nt' else os.fsencode(keccak),buffer,len(pads),c.byref(self.handle)),'key setup')
        self.key_setup_seconds=perf_counter()-start
    def _ensure(self):
        if self.closed or not self.handle:raise NativeError('Native cipher is closed or unavailable')
    def _blocks(self,data,decrypt):
        self._ensure();data=require_bytes(data,'blocks')
        if len(data)%16 or len(data)>1<<26:raise ValueError('Need whole 16-byte blocks within the 64 MiB call limit')
        if not data:return b''
        start=perf_counter();incoming=c.create_string_buffer(data);outgoing=c.create_string_buffer(len(data))
        _check(self.dll.cs_crypt(self.handle,incoming,outgoing,len(data),int(decrypt)),'block operation')
        result=outgoing.raw
        self.timings=dict(blocks=len(data)//16,bytes=len(data),wall_seconds=perf_counter()-start)
        return result
    def encrypt_blocks(self,data):return self._blocks(data,False)
    def decrypt_blocks(self,data):return self._blocks(data,True)
    def encrypt_block(self,data):return self.encrypt_blocks(require_bytes(data,'block',16))
    def decrypt_block(self,data):return self.decrypt_blocks(require_bytes(data,'block',16))
    def cmac_digest(self,data):
        self._ensure();data=require_bytes(data,'CMAC input')
        if len(data)>1<<21:raise ValueError('CMAC input exceeds native guard')
        incoming=c.create_string_buffer(data);outgoing=c.create_string_buffer(16)
        _check(self.dll.cs_cmac(self.handle,incoming,len(data),outgoing),'CMAC')
        return outgoing.raw
    def close(self):
        if not self.closed:
            self.dll.cs_close(self.handle);self.handle=c.c_void_p();self.closed=True
    def __enter__(self):self._ensure();return self
    def __exit__(self,*exc):self.close()
