# SPDX-License-Identifier: Apache-2.0
"""Portable OpenCL candidate backend for the unchanged fixed COLDSTEEL-UFN profile.

Raw independent blocks only; no authentication or file/sector mode is implied.
Explicit GPU selection, no CPU fallback, no third-party Python OpenCL wrapper.
"""
from __future__ import annotations

import ctypes as c
import hashlib
import operator
import os
import sys
from pathlib import Path
from time import perf_counter

from Crypto.Hash import KMAC256
from .opencl_platform import load_opencl,enumerate_gpus

DESCRIPTOR = bytes.fromhex('000100800100003000500040')
SCHEDULE_CUSTOM = b'COLDSTEEL-UFN-round-keys-v1'
ROUND_CUSTOM = b'COLDSTEEL-UFN-round-F-v1'
PROFILE = 'COLDSTEEL-UFN-128-256-48-80-R64-v1'
DEFAULT_CHUNK_BLOCKS = 4096
MAX_CHUNK_BLOCKS = 4096
MAX_INDEPENDENT_KEYS = 16
MAX_INDEPENDENT_BLOCKS = 4096


class OpenCLError(RuntimeError):
    pass


def _check(code, operation):
    if code:
        raise OpenCLError(f'{operation}: OpenCL status {code}')


def _bytes(value, name, length=None):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f'{name} must be bytes-like')
    result = bytes(value)
    if length is not None and len(result) != length:
        raise ValueError(f'{name} must contain exactly {length} bytes')
    return result


def _left_encode(n):
    size = max(1, (n.bit_length()+7)//8)
    return bytes([size])+n.to_bytes(size, 'big')


def _encode_string(s):
    return _left_encode(len(s)*8)+s


def _bytepad(s, width=136):
    result = _left_encode(width)+s
    return result+bytes((-len(result)) % width)


def _key_pads(key):
    operative = KMAC256.new(key=key, data=DESCRIPTOR, custom=SCHEDULE_CUSTOM, mac_len=32).digest()
    pads = _bytepad(_encode_string(b'KMAC')+_encode_string(ROUND_CUSTOM))+_bytepad(_encode_string(operative))
    if len(pads) != 272:
        raise RuntimeError('Unexpected KMAC prefix size')
    return pads


class OpenCLGPU:
    """One non-thread-safe, bounded-batch GPU context; candidate platform loader.

    Close it explicitly, preferably using a with statement. Host-library key
    setup is unchanged; the GPU caches the two-block KMAC round-function prefix.
    The GPU implementation is unmasked and is not the protected FPGA profile.
    """

    def __init__(self, key, *, chunk_blocks=None, device_index=None, vendor=None):
        key = _bytes(key, 'key', 32)
        if chunk_blocks is None:chunk_blocks=int(os.environ.get('COLDSTEEL_OPENCL_CHUNK_BLOCKS',DEFAULT_CHUNK_BLOCKS))
        if device_index is None:device_index=int(os.environ.get('COLDSTEEL_OPENCL_DEVICE_INDEX','0'))
        self.vendor_filter=(vendor or os.environ.get('COLDSTEEL_OPENCL_VENDOR','any' if sys.platform=='darwin' else 'amd' if os.name=='nt' else 'intel')).lower()
        if self.vendor_filter not in ('amd','intel','any'):raise ValueError('Unknown OpenCL vendor filter')
        if isinstance(chunk_blocks, bool) or not 1 <= operator.index(chunk_blocks) <= MAX_CHUNK_BLOCKS:
            raise ValueError(f'chunk_blocks must be an integer in 1..{MAX_CHUNK_BLOCKS}')
        if isinstance(device_index, bool) or operator.index(device_index) < 0:
            raise ValueError('device_index must be a nonnegative integer')
        self.chunk_blocks = operator.index(chunk_blocks)
        self._resources = []
        self._kernel_args = {}
        self._buffers = []
        self.closed = False
        self.cleanup_errors = []
        self.timings = {}
        self.batch_timings = {}
        self._multi_buffers = None
        start = perf_counter()
        self.cl,self.loader_metadata = load_opencl()
        self._bind()
        try:
            self._open(operator.index(device_index))
            self.context_setup_seconds = perf_counter()-start
            self.set_key(key)
        except BaseException:
            self.close()
            raise

    def _bind(self):
        p, u, z, q, i = c.c_void_p, c.c_uint, c.c_size_t, c.c_ulonglong, c.c_int
        pp, pu, pz, pi = c.POINTER(p), c.POINTER(u), c.POINTER(z), c.POINTER(i)
        specs = {
            'clGetPlatformIDs': ([u, pp, pu], i),
            'clGetDeviceIDs': ([p, q, u, pp, pu], i),
            'clGetPlatformInfo': ([p, u, z, p, pz], i),
            'clGetDeviceInfo': ([p, u, z, p, pz], i),
            'clCreateContext': ([c.POINTER(c.c_ssize_t), u, pp, p, p, pi], p),
            'clCreateCommandQueue': ([p, p, q, pi], p),
            'clCreateProgramWithSource': ([p, u, c.POINTER(c.c_char_p), pz, pi], p),
            'clBuildProgram': ([p, u, pp, c.c_char_p, p, p], i),
            'clGetProgramBuildInfo': ([p, p, u, z, p, pz], i),
            'clCreateKernel': ([p, c.c_char_p, pi], p),
            'clCreateBuffer': ([p, q, z, p, pi], p),
            'clSetKernelArg': ([p, u, z, p], i),
            'clEnqueueWriteBuffer': ([p, p, u, z, z, p, u, pp, pp], i),
            'clEnqueueReadBuffer': ([p, p, u, z, z, p, u, pp, pp], i),
            'clEnqueueFillBuffer': ([p, p, p, z, z, z, u, pp, pp], i),
            'clEnqueueNDRangeKernel': ([p, p, u, pz, pz, pz, u, pp, pp], i),
            'clWaitForEvents': ([u, pp], i),
            'clGetEventProfilingInfo': ([p, u, z, p, pz], i),
            'clFinish': ([p], i),
        }
        for kind in ('Event', 'MemObject', 'Kernel', 'Program', 'CommandQueue', 'Context'):
            specs['clRelease'+kind] = ([p], i)
        for name, (args, ret) in specs.items():
            function = getattr(self.cl, name)
            function.argtypes, function.restype = args, ret

    def _info(self, function, handle, field, scalar=None):
        if scalar:
            value = scalar()
            _check(function(handle, field, c.sizeof(value), c.byref(value), None), 'get scalar info')
            return value.value
        size = c.c_size_t()
        _check(function(handle, field, 0, None, c.byref(size)), 'get info size')
        if not 0 < size.value <= 1048576:
            raise OpenCLError('Unexpected runtime property size')
        value = c.create_string_buffer(size.value)
        _check(function(handle, field, size.value, value, None), 'get info')
        return value.value.decode('utf-8', errors='replace')

    def _owned(self, kind, function, *args):
        error = c.c_int()
        handle = function(*args, c.byref(error))
        _check(error.value, function.__name__)
        if not handle:
            raise OpenCLError(f'{function.__name__} returned a null object')
        self._resources.append((kind, handle))
        return handle

    def _open(self, device_index):
        cl = self.cl
        available=enumerate_gpus(cl,self.vendor_filter)
        if device_index>=len(available):raise OpenCLError('Requested GPU is unavailable; no CPU fallback')
        selected=available[device_index];platform=selected['platform_handle'];self.device=selected['device_handle']
        self.metadata = {'profile': PROFILE, 'backend': ('Apple' if sys.platform=='darwin' else 'Windows' if os.name=='nt' else 'Linux')+' '+self.vendor_filter+' OpenCL candidate', 'device_index': device_index,
                         'chunk_blocks': self.chunk_blocks, 'max_chunk_blocks': MAX_CHUNK_BLOCKS,
                         'max_independent_keys': MAX_INDEPENDENT_KEYS,
                         'max_independent_blocks': MAX_INDEPENDENT_BLOCKS,
                         'vendor_filter':self.vendor_filter,**selected['metadata'],**self.loader_metadata}
        self._uniform_independent = self.metadata['vendor_id']==0x8086
        self.metadata['independent_dispatch']='one-key-per-dispatch' if self._uniform_independent else 'per-block-key-index'
        for label, field in (('device',0x102B), ('vendor',0x102C), ('driver',0x102D),
                             ('opencl',0x102F), ('opencl_c',0x103D)):
            self.metadata[label] = self._info(cl.clGetDeviceInfo, self.device, field)
        for label, field, scalar in (('compiler_available',0x1028,c.c_uint),
                                     ('compute_units',0x1002,c.c_uint),
                                     ('unified_memory',0x1035,c.c_uint),
                                     ('max_allocation_bytes',0x1010,c.c_ulonglong),
                                     ('profiling_timer_resolution_ns',0x1025,c.c_size_t)):
            self.metadata[label] = self._info(cl.clGetDeviceInfo, self.device, field, scalar)
        if not self.metadata['compiler_available']:
            raise OpenCLError('Selected GPU compiler is unavailable')
        properties = (c.c_ssize_t*3)(0x1084, platform, 0)
        devices = (c.c_void_p*1)(self.device)
        self.context = self._owned('Context', cl.clCreateContext, properties, 1, devices, None, None)
        self.queue = self._owned('CommandQueue', cl.clCreateCommandQueue, self.context, self.device, 2)
        source = Path(__file__).with_name('coldsteel.cl').read_bytes()
        self.metadata.update(kernel_sha256=hashlib.sha256(source).hexdigest(), build_options='-cl-std=CL1.2')
        source_arg, length = c.c_char_p(source), c.c_size_t(len(source))
        self.program = self._owned('Program', cl.clCreateProgramWithSource, self.context, 1,
                                   c.byref(source_arg), c.byref(length))
        start = perf_counter()
        status = cl.clBuildProgram(self.program, 1, devices, self.metadata['build_options'].encode(), None, None)
        size = c.c_size_t()
        _check(cl.clGetProgramBuildInfo(self.program, self.device, 0x1183, 0, None, c.byref(size)), 'build log size')
        log = c.create_string_buffer(max(1, size.value))
        _check(cl.clGetProgramBuildInfo(self.program, self.device, 0x1183, len(log), log, None), 'build log')
        self.build_log = log.value.decode('utf-8', errors='replace')
        _check(status, 'build program: '+self.build_log)
        self.build_seconds = perf_counter()-start
        self.kernels = {name: self._owned('Kernel', cl.clCreateKernel, self.program, name.encode())
                        for name in ('init_prefix', 'kmac_probe', 'coldsteel_blocks', 'init_prefix_many', 'coldsteel_blocks_many', 'coldsteel_blocks_key')}
        self.pads = self._buffer(272)
        self.prefix = self._buffer(200)
        # Also enough room for 32-byte KMAC probes for the bounded batch size.
        self.input = self._buffer(self.chunk_blocks*32)
        self.output = self._buffer(self.chunk_blocks*32)

    def _buffer(self, size):
        if size > self.metadata['max_allocation_bytes']:
            raise OpenCLError('Requested buffer exceeds the device allocation limit')
        handle = self._owned('MemObject', self.cl.clCreateBuffer, self.context, 1, size, None)
        self._buffers.append((handle, size))
        return handle

    def _ensure_open(self):
        if self.closed:
            raise RuntimeError('GPU backend is closed')

    def _write(self, handle, data):
        if not data:
            return
        view = c.create_string_buffer(data)
        _check(self.cl.clEnqueueWriteBuffer(self.queue, handle, 1, 0, len(data), view, 0, None, None), 'write buffer')

    def _read(self, handle, size):
        data = c.create_string_buffer(size)
        _check(self.cl.clEnqueueReadBuffer(self.queue, handle, 1, 0, size, data, 0, None, None), 'read buffer')
        return data.raw

    def _enqueue(self, name, count, args):
        """Submit on this context's in-order queue; caller owns the event."""
        kernel = self.kernels[name]
        for index, (kind, value) in enumerate(args):
            slot = (name, index)
            if self._kernel_args.get(slot) == (kind, value):
                continue
            item = c.c_void_p(value) if kind == 'buffer' else c.c_uint(value)
            _check(self.cl.clSetKernelArg(kernel, index, c.sizeof(item), c.byref(item)), 'set kernel arg')
            self._kernel_args[slot] = (kind, value)
        work_size, event = c.c_size_t(count), c.c_void_p()
        _check(self.cl.clEnqueueNDRangeKernel(self.queue, kernel, 1, None, c.byref(work_size), None,
                                             0, None, c.byref(event)), 'launch '+name)
        return event

    def _event_seconds(self, event):
        start, end = c.c_ulonglong(), c.c_ulonglong()
        for field, value in ((0x1282,start), (0x1283,end)):
            _check(self.cl.clGetEventProfilingInfo(event, field, c.sizeof(value), c.byref(value), None), 'profile kernel')
        if end.value < start.value:
            raise OpenCLError('Nonmonotonic device event timing')
        return (end.value-start.value)*1e-9

    def _release_events(self, events):
        error = None
        for event in events:
            status = self.cl.clReleaseEvent(event)
            if status and error is None:
                error = OpenCLError(f'release event: OpenCL status {status}')
        if error is not None:
            raise error

    def _launch(self, name, count, args):
        event = self._enqueue(name, count, args)
        try:
            _check(self.cl.clWaitForEvents(1, c.byref(event)), 'wait '+name)
            return self._event_seconds(event)
        finally:
            self._release_events((event,))

    def set_key(self, key):
        """Reinitialize this context with a 32-byte key; no old-key reuse."""
        self._ensure_open()
        key = _bytes(key, 'key', 32)
        self._key_ready = False
        start = perf_counter()
        pads = _key_pads(key)
        self._write(self.pads, pads)
        kernel = self._launch('init_prefix', 1, [('buffer',self.pads),('buffer',self.prefix)])
        self.key_setup = {'wall_seconds': perf_counter()-start, 'device_seconds': kernel}
        self._key_ready = True

    def probe_kmac(self, messages):
        """Bounded functional test hook: equal message lengths in 0..32."""
        self._ensure_open()
        if not self._key_ready:
            raise RuntimeError('Key setup did not complete')
        messages = [_bytes(x,'message') for x in messages]
        if not messages or len(messages) > self.chunk_blocks or len({len(x) for x in messages}) != 1:
            raise ValueError('Need 1..chunk_blocks equally sized messages')
        length = len(messages[0])
        if length > 32:
            raise ValueError('Probe messages may contain at most 32 bytes')
        self._write(self.input, b''.join(x+bytes(32-length) for x in messages))
        self._launch('kmac_probe', len(messages), [('buffer',self.prefix),('buffer',self.input),
                     ('buffer',self.output),('uint',length),('uint',len(messages))])
        result = self._read(self.output, 32*len(messages))
        return [result[i:i+32] for i in range(0,len(result),32)]

    def _blocks(self, data, decrypt):
        self._ensure_open()
        if not self._key_ready:
            raise RuntimeError('Key setup did not complete')
        data = _bytes(data, 'blocks')
        if len(data) % 16:
            raise ValueError('Input must contain a whole number of 16-byte blocks')
        start, kernel_seconds, parts = perf_counter(), 0.0, []
        for offset in range(0, len(data), self.chunk_blocks*16):
            part = data[offset:offset+self.chunk_blocks*16]
            self._write(self.input, part)
            kernel_seconds += self._launch('coldsteel_blocks', len(part)//16,
                [('buffer',self.prefix),('buffer',self.input),('buffer',self.output),
                 ('uint',len(part)//16),('uint',int(decrypt))])
            parts.append(self._read(self.output, len(part)))
        result = b''.join(parts)
        self.timings = {'blocks':len(data)//16, 'bytes':len(data), 'wall_seconds':perf_counter()-start,
                        'kernel_seconds':kernel_seconds, 'includes_transfers':True,
                        'chunk_blocks':self.chunk_blocks,
                        'dispatches':(len(data)//16+self.chunk_blocks-1)//self.chunk_blocks,
                        'includes_context_or_key_setup':False}
        return result

    def encrypt_blocks(self, plaintext):
        return self._blocks(plaintext, False)

    def decrypt_blocks(self, ciphertext):
        return self._blocks(ciphertext, True)

    def encrypt_independent(self, requests):
        """Encrypt bounded (key, blocks) requests with separate prefix slots.

        Input order and per-request block boundaries are retained. The configured
        single-key prefix is untouched. This raw API supplies no authentication.
        """
        self._ensure_open()
        rows=[];total=0
        for index,item in enumerate(requests):
            if index == MAX_INDEPENDENT_KEYS:
                raise ValueError('At most 16 independent keys fit one GPU batch')
            if not isinstance(item,(tuple,list)) or len(item)!=2:
                raise TypeError('Each independent request must be (key, blocks)')
            key=_bytes(item[0],'key',32);data=_bytes(item[1],'blocks')
            if len(data)%16:raise ValueError('Independent input must contain whole 16-byte blocks')
            total+=len(data)//16
            if total>MAX_INDEPENDENT_BLOCKS:raise ValueError('Independent GPU batch exceeds 4096 blocks')
            rows.append((key,data))
        start=perf_counter()
        if not total:
            self.batch_timings=dict(requests=len(rows),blocks=0,wall_seconds=perf_counter()-start,kernel_seconds=0.0)
            return [b'' for _ in rows]
        try:
            if self._multi_buffers is None:
                self._multi_buffers=tuple(self._buffer(size) for size in (
                    MAX_INDEPENDENT_KEYS*272,MAX_INDEPENDENT_KEYS*200,
                    MAX_INDEPENDENT_BLOCKS,MAX_INDEPENDENT_BLOCKS*16,MAX_INDEPENDENT_BLOCKS*16))
            pads,prefixes,key_ids,incoming,outgoing=self._multi_buffers
            self._write(pads,b''.join(_key_pads(key) for key,_ in rows))
            if not self._uniform_independent:self._write(key_ids,b''.join(bytes([i])*(len(data)//16) for i,(_,data) in enumerate(rows)))
            self._write(incoming,b''.join(data for _,data in rows))
            events=[]
            try:
                events.append(self._enqueue('init_prefix_many',len(rows),[
                    ('buffer',pads),('buffer',prefixes),('uint',len(rows))]))
                if self._uniform_independent:
                    offset=0
                    for slot,(_,data) in enumerate(rows):
                        count=len(data)//16
                        if count:
                            events.append(self._enqueue('coldsteel_blocks_key',count,[('buffer',prefixes),('buffer',incoming),('buffer',outgoing),
                                ('uint',count),('uint',slot),('uint',len(rows)),('uint',offset)]))
                        offset+=count
                else:
                    events.append(self._enqueue('coldsteel_blocks_many',total,[('buffer',prefixes),('buffer',key_ids),
                        ('buffer',incoming),('buffer',outgoing),('uint',total),('uint',len(rows))]))
                # This is a blocking read on an in-order queue. Both kernels
                # finish before output or profiling data is consumed. Writes
                # remain blocking, so host-buffer lifetimes are unchanged.
                flat=self._read(outgoing,total*16)
                device_times=[self._event_seconds(event) for event in events]
                setup,kernel=device_times[0],sum(device_times[1:])
            finally:
                self._release_events(events)
            result=[];offset=0
            for _,data in rows:
                result.append(flat[offset:offset+len(data)]);offset+=len(data)
            self.batch_timings=dict(requests=len(rows),blocks=total,bytes=total*16,
                wall_seconds=perf_counter()-start,kernel_seconds=setup+kernel,
                prefix_kernel_seconds=setup,crypt_kernel_seconds=kernel,includes_key_setup_and_transfers=True)
            return result
        except BaseException:
            self.close();raise

    def encrypt_keyed_sector_blocks(self, key, data):
        """One 512-byte Intel request, fresh prefix; one final blocking read.

        Both kernels use this context's in-order queue. No key/prefix is reused
        between calls. Errors close the context before any result is returned.
        """
        self._ensure_open()
        key = _bytes(key, 'key', 32)
        data = _bytes(data, 'blocks', 512)
        if self.metadata.get('vendor_id') != 0x8086 or self.chunk_blocks < 32:
            self.set_key(key)
            return self.encrypt_blocks(data)
        self._key_ready = False
        start = perf_counter()
        events = []
        try:
            try:
                self._write(self.pads, _key_pads(key))
                self._write(self.input, data)
                events.append(self._enqueue('init_prefix', 1,
                    [('buffer',self.pads),('buffer',self.prefix)]))
                events.append(self._enqueue('coldsteel_blocks',32,
                    [('buffer',self.prefix),('buffer',self.input),('buffer',self.output),
                     ('uint',32),('uint',0)]))
                result = self._read(self.output,512)
                setup,kernel = (self._event_seconds(event) for event in events)
                self.key_setup = dict(device_seconds=setup,combined_with_blocks=True)
                self.timings = dict(blocks=32,bytes=512,wall_seconds=perf_counter()-start,
                    kernel_seconds=setup+kernel,prefix_kernel_seconds=setup,
                    crypt_kernel_seconds=kernel,includes_transfers=True,
                    includes_context_or_key_setup=True,dispatches=2,
                    keyed_sector_single_read=True,chunk_blocks=self.chunk_blocks)
            finally:
                self._release_events(events)
        except BaseException:
            self.close()
            raise
        self._key_ready = True
        return result

    def close(self):
        """Best-effort buffer overwrite and release; no physical-erasure claim."""
        if getattr(self, 'closed', True):
            return
        queue = getattr(self, 'queue', None)
        if queue:
            zero = c.c_ubyte(0)
            for handle, size in self._buffers:
                status = self.cl.clEnqueueFillBuffer(queue,handle,c.byref(zero),1,0,size,0,None,None)
                if status:
                    self.cleanup_errors.append(('buffer overwrite',status))
            status = self.cl.clFinish(queue)
            if status:
                self.cleanup_errors.append(('finish',status))
        for kind, handle in reversed(self._resources):
            status = getattr(self.cl, 'clRelease'+kind)(handle)
            if status:
                self.cleanup_errors.append(('release '+kind,status))
        self._resources.clear()
        self._buffers.clear()
        self._kernel_args.clear()
        self.closed = True

    def __enter__(self):
        self._ensure_open()
        return self

    def __exit__(self, *exc):
        self.close()
