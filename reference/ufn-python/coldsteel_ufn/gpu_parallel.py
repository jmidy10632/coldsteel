# SPDX-License-Identifier: Apache-2.0
"""Bounded native authentication workers with a single owner-thread GPU service.

Each record executes the existing SIV/storage operation in its own worker
Backend. Only CTR block requests cross the private queue. GPU key setup and
execution are serialized by the coordinator; verified results remain ordered.
"""
from concurrent.futures import Future
from queue import Queue,Empty

from .backends import Backend
from .core import require_bytes
from .parallel import ParallelNative,_integer


class ParallelGPU(ParallelNative):
    """Storage-only coordinator; one native MAC context per independent job.

    Queue bounds count submitted/unconsumed records, as in ParallelNative.
    Each active worker can have at most one outstanding GPU request. Closing or
    failing an ordered operation drains running workers before staged cleanup.
    """
    def __init__(self,*,workers=None,max_in_flight=None,native_library=None,max_gpu_batch_requests=8):
        self.max_gpu_batch_requests=_integer(max_gpu_batch_requests,'max_gpu_batch_requests',16)
        super().__init__(workers=workers,max_in_flight=max_in_flight,native_library=native_library)
        self.coordinator.close()
        self.coordinator=Backend('gpu',native_library=native_library)
        self._requests=Queue(maxsize=self.workers)
        self._failure_message=None
        self._rpc=dict(gpu_requests_submitted=0,gpu_requests_completed=0,gpu_requests_pending=0,
                       peak_gpu_requests_pending=0,worker_sessions_created=0,worker_sessions_closed=0,
                       gpu_service_batches=0,gpu_multi_key_batches=0,gpu_requests_in_multi_key_batches=0,
                       peak_gpu_batch_requests=0)
    def _job_backend(self):
        return _WorkerGPU(self)
    def _request(self,key,data):
        # Called only by a worker's private Backend. Snapshot immutable bytes;
        # Request keys/data never enter stats, metadata, logs or error messages.
        key=require_bytes(key,'key',32);data=require_bytes(data,'blocks')
        reply=Future()
        with self._lock:
            self._rpc['gpu_requests_submitted']+=1;self._rpc['gpu_requests_pending']+=1
            self._rpc['peak_gpu_requests_pending']=max(self._rpc['peak_gpu_requests_pending'],self._rpc['gpu_requests_pending'])
        self._requests.put((key,data,reply))
        return reply.result()
    def _pump(self):
        self._ensure()
        try:first=self._requests.get(timeout=0.01)
        except Empty:return
        ready=[first]
        while len(ready)<self.max_gpu_batch_requests:
            try:ready.append(self._requests.get_nowait())
            except Empty:break
        # Do not delay to fill a batch. Partition ready requests at 4096 blocks;
        # full-size file records keep the existing single-key GPU route.
        group=[];blocks=0
        for request in ready:
            count=len(request[1])//16
            if group and blocks+count>4096:
                self._service(group);group=[];blocks=0
            group.append(request);blocks+=count
        if group:self._service(group)
    def _service(self,group):
        result=None;error=None
        with self._lock:
            self._rpc['gpu_service_batches']+=1
            self._rpc['peak_gpu_batch_requests']=max(self._rpc['peak_gpu_batch_requests'],len(group))
            if len(group)>1:
                self._rpc['gpu_multi_key_batches']+=1;self._rpc['gpu_requests_in_multi_key_batches']+=len(group)
        try:
            if self.coordinator.closed and self._failure_message is not None:
                raise RuntimeError(self._failure_message)
            self.coordinator._ensure()
            if len(group)==1:result=[self.coordinator.gpu_blocks(group[0][0],group[0][1])]
            else:result=self.coordinator.gpu_blocks_many([(key,data) for key,data,_ in group])
            if len(result)!=len(group) or any(len(out)!=len(row[1]) for row,out in zip(group,result,strict=True)):
                raise RuntimeError('GPU returned an incorrect queued batch shape')
        except BaseException as caught:
            if self._failure_message is None:self._failure_message=f'{type(caught).__name__}: {caught}'
            error=caught;self.coordinator.close()
        finally:
            with self._lock:
                self._rpc['gpu_requests_pending']-=len(group);self._rpc['gpu_requests_completed']+=len(group)
            for _ in group:self._requests.task_done()
        for index,(_,_,reply) in enumerate(group):
            if error is not None:reply.set_exception(error)
            else:reply.set_result(result[index])
    def _result(self,future):
        while not future.done():self._pump()
        return future.result()
    def _drain(self,futures):
        # A plain wait would deadlock workers waiting for owner-thread CTR.
        pending=tuple(futures)
        while any(not future.done() for future in pending):self._pump()
        if not self._requests.empty():raise RuntimeError('GPU request queue did not drain')
    @property
    def stats(self):
        result=super().stats
        with self._lock:result.update(self._rpc)
        result.update(backend='gpu-parallel',gpu_ctr_calls=self.coordinator.stats['gpu_ctr_calls'],
                      gpu_blocks=self.coordinator.stats['gpu_blocks'])
        return result
    @property
    def metadata(self):
        return dict(self.coordinator.metadata,backend='gpu-parallel',workers=self.workers,
                    max_in_flight=self.max_in_flight,gpu_owner_thread_only=True,authentication='worker-local native CMAC/S2V',
                    max_gpu_batch_requests=self.max_gpu_batch_requests,gpu_batch_blocks_limit=4096,
                    independent_prefix_slots=True,wait_to_fill_gpu_batch=False)


class _WorkerGPU(Backend):
    """Worker-owned native MAC/CTR-key view; owns no OpenCL resources."""
    def __init__(self,service):
        super().__init__('gpu',native_library=service.native_library)
        self._service=service
        with service._lock:service._rpc['worker_sessions_created']+=1
    def gpu_blocks(self,key,data):
        self._ensure()
        return self._service._request(key,data)
    def close(self):
        if not self.closed:
            super().close()
            with self._service._lock:self._service._rpc['worker_sessions_closed']+=1
