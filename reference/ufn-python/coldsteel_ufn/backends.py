# SPDX-License-Identifier: Apache-2.0
"""Explicit execution backends; authenticated mode/domain selection is unchanged."""
from contextlib import contextmanager
import threading

from .core import COLDSTEELUFN,require_bytes

BACKENDS=('python','native','gpu')

class Backend:
    """Reusable operation-scoped backend. One calling thread per instance.

    GPU uses native CMAC and batched GPU CTR. Explicit GPU failure never causes
    fallback. Python remains the compatibility default; native is opt-in too.
    """
    def __init__(self,name='python',*,native_library=None):
        if name not in BACKENDS:raise ValueError('Unknown execution backend')
        self.name=name;self.native_library=native_library
        self.closed=False;self._owner=threading.get_ident();self._gpu=None
        self._resources=set()
        self.stats=dict(backend=name,gpu_ctr_calls=0,gpu_blocks=0,native_pairs=0,cpu_fallback=False,
                        gpu_batch_calls=0,gpu_requests_batched=0)
        self.metadata={'backend':name}
    def _ensure(self):
        if self.closed:raise RuntimeError('Execution backend is closed')
        if self.name!='python' and threading.get_ident()!=self._owner:
            raise RuntimeError('Use a separate accelerated backend per calling thread')
    def ciphers(self,mac_key,ctr_key):
        self._ensure()
        if self.name=='python':return COLDSTEELUFN(mac_key),COLDSTEELUFN(ctr_key)
        from .native import NativeCipher
        mac=NativeCipher(mac_key,library=self.native_library)
        self._resources.add(mac)
        self.metadata['native']=mac.metadata
        try:
            if self.name=='native':
                ctr=NativeCipher(ctr_key,library=self.native_library)
            else:
                ctr=_GPUCipher(self,ctr_key)
            self._resources.add(ctr)
            self.stats['native_pairs']+=1
            return mac,ctr
        except BaseException:
            self.release((mac,));raise
    def gpu_blocks(self,key,data):
        self._ensure()
        try:
            created=self._gpu is None
            if created:
                from .opencl import OpenCLGPU
                self._gpu=OpenCLGPU(key)
                self.metadata['gpu']=self._gpu.metadata
                self.metadata['gpu_build_log']=self._gpu.build_log
            if len(data)==512 and self._gpu.metadata.get('vendor_id')==0x8086 and self._gpu.chunk_blocks>=32:
                result=self._gpu.encrypt_keyed_sector_blocks(key,data)
            else:
                if not created:self._gpu.set_key(key)
                result=self._gpu.encrypt_blocks(data)
            self.stats['gpu_ctr_calls']+=1;self.stats['gpu_blocks']+=len(data)//16
            return result
        except BaseException:
            # An accelerator error terminates this session; authentication is
            # never bypassed and the operation is not retried on another engine.
            self.close();raise
    def release(self,resources):
        for resource in resources:
            if hasattr(resource,'close'):resource.close()
            self._resources.discard(resource)
    def gpu_blocks_many(self,requests):
        """Owner-thread independent-key CTR service; no authentication bypass."""
        self._ensure()
        try:
            rows=[];blocks=0
            for item in requests:
                if len(rows)==16:raise ValueError('Too many independent GPU requests')
                if not isinstance(item,(tuple,list)) or len(item)!=2:raise TypeError('Expected (key, blocks) requests')
                key=require_bytes(item[0],'key',32);data=require_bytes(item[1],'blocks')
                if len(data)%16:raise ValueError('Expected whole independent blocks')
                blocks+=len(data)//16
                if blocks>4096:raise ValueError('Independent GPU request limit exceeded')
                rows.append((key,data))
            if not rows:return []
            if self._gpu is None:
                from .opencl import OpenCLGPU
                self._gpu=OpenCLGPU(rows[0][0]);self.metadata['gpu']=self._gpu.metadata
                self.metadata['gpu_build_log']=self._gpu.build_log
            result=self._gpu.encrypt_independent(rows)
            if len(result)!=len(rows) or any(len(out)!=len(row[1]) for row,out in zip(rows,result,strict=True)):
                raise RuntimeError('GPU returned an incorrect independent batch shape')
            self.stats['gpu_ctr_calls']+=len(rows);self.stats['gpu_blocks']+=blocks
            self.stats['gpu_batch_calls']+=1;self.stats['gpu_requests_batched']+=len(rows)
            return result
        except BaseException:
            self.close();raise
    def close(self):
        if not self.closed:
            self.release(tuple(self._resources))
            if self._gpu:
                self._gpu.close()
                self.metadata['gpu_cleanup_errors']=self._gpu.cleanup_errors
            self.closed=True
    def __enter__(self):self._ensure();return self
    def __exit__(self,*exc):self.close()

class _GPUCipher:
    def __init__(self,backend,key):self.backend=backend;self.key=require_bytes(key,'key',32);self.closed=False
    def encrypt_blocks(self,data):
        if self.closed:raise RuntimeError('GPU key view is closed')
        return self.backend.gpu_blocks(self.key,data)
    def encrypt_block(self,data):return self.encrypt_blocks(require_bytes(data,'block',16))
    def close(self):self.key=None;self.closed=True

@contextmanager
def backend_scope(selection):
    if isinstance(selection,Backend):
        selection._ensure();yield selection
    else:
        with Backend(selection) as backend:yield backend
