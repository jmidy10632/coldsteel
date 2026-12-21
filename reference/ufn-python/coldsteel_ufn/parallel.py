# SPDX-License-Identifier: Apache-2.0
"""Bounded native execution across independent authenticated records."""
from collections import deque
from concurrent.futures import ThreadPoolExecutor,wait
from contextlib import contextmanager
import os
import threading

from .backends import Backend,BACKENDS

STORAGE_BACKENDS=(*BACKENDS,'native-parallel','gpu-parallel')
MAX_WORKERS=32
MAX_IN_FLIGHT=128

def _integer(value,name,limit):
    if type(value) is not int or not 1 <= value <= limit:
        raise ValueError(f'{name} must be an integer in 1..{limit}')
    return value

class ParallelNative:
    """Reusable, owner-thread coordinator with independent native worker jobs.

    Use as a context manager. Every job closes its own Backend before its future
    completes. Only the coordinator consumes input or returns ordered results.
    """
    def __init__(self,*,workers=None,max_in_flight=None,native_library=None):
        available=getattr(os,'process_cpu_count',os.cpu_count)() or 1
        self.workers=_integer(min(8,available) if workers is None else workers,'workers',MAX_WORKERS)
        self.max_in_flight=_integer(2*self.workers if max_in_flight is None else max_in_flight,
                                    'max_in_flight',MAX_IN_FLIGHT)
        self.native_library=native_library
        self.closed=False;self._active=False;self._owner=threading.get_ident()
        self._lock=threading.Lock();self._threads=set()
        self._stats=dict(submitted=0,results_consumed=0,cancelled_queued=0,failed_operations=0,
                         peak_in_flight=0,active_jobs=0,peak_active_jobs=0)
        self.coordinator=Backend('native',native_library=native_library)
        self._executor=ThreadPoolExecutor(max_workers=self.workers,thread_name_prefix='coldsteel-native')
    def _ensure(self):
        if self.closed:raise RuntimeError('Parallel native session is closed')
        if threading.get_ident()!=self._owner:raise RuntimeError('Use a separate parallel session per calling thread')
    @property
    def stats(self):
        with self._lock:
            return dict(backend='native-parallel',workers=self.workers,max_in_flight=self.max_in_flight,
                        worker_threads_used=len(self._threads),cpu_fallback=False,**self._stats)
    def _execute(self,function,item):
        with self._lock:
            self._threads.add(threading.get_ident());self._stats['active_jobs']+=1
            self._stats['peak_active_jobs']=max(self._stats['peak_active_jobs'],self._stats['active_jobs'])
        try:
            with self._job_backend() as backend:
                return function(item,backend)
        finally:
            with self._lock:self._stats['active_jobs']-=1
    def _job_backend(self):
        return Backend('native',native_library=self.native_library)
    def _result(self,future):
        return future.result()
    def _drain(self,futures):
        wait(tuple(futures))
    @contextmanager
    def _ordered(self,function,items):
        """Private ordered mapping, bounded by submitted/unconsumed futures."""
        self._ensure()
        if self._active:raise RuntimeError('A parallel session can process only one operation at a time')
        source=iter(items)
        self._active=True
        pending=deque()
        def results():
            exhausted=False
            while pending or not exhausted:
                while not exhausted and len(pending)<self.max_in_flight:
                    try:item=next(source)
                    except StopIteration:exhausted=True;break
                    pending.append(self._executor.submit(self._execute,function,item))
                    with self._lock:
                        self._stats['submitted']+=1
                        self._stats['peak_in_flight']=max(self._stats['peak_in_flight'],len(pending))
                if pending:
                    value=self._result(pending[0])
                    pending.popleft()
                    with self._lock:self._stats['results_consumed']+=1
                    yield value
        iterator=results()
        try:
            yield iterator
        except BaseException:
            with self._lock:self._stats['failed_operations']+=1
            raise
        finally:
            iterator.close()
            for future in pending:
                if future.cancel():
                    with self._lock:self._stats['cancelled_queued']+=1
            # Running native calls cannot be cancelled. Drain them before the
            # caller releases staged state or reuses this session.
            self._drain(pending)
            pending.clear()
            if hasattr(source,'close'):source.close()
            self._active=False
    def close(self):
        if self.closed:return
        self._ensure()
        if self._active:raise RuntimeError('Finish the active operation before closing its session')
        self._executor.shutdown(wait=True,cancel_futures=True)
        self.coordinator.close();self.closed=True
    def __enter__(self):self._ensure();return self
    def __exit__(self,*exc):self.close()

@contextmanager
def storage_scope(selection,*,workers=None,max_in_flight=None):
    if isinstance(selection,ParallelNative):
        if workers is not None or max_in_flight is not None:
            raise ValueError('Configure worker limits on the supplied ParallelNative instance')
        selection._ensure();yield selection
    elif selection in ('native-parallel','gpu-parallel'):
        if selection=='gpu-parallel':
            from .gpu_parallel import ParallelGPU
            constructor=ParallelGPU
        else:constructor=ParallelNative
        with constructor(workers=workers,max_in_flight=max_in_flight) as session:yield session
    else:
        if workers is not None or max_in_flight is not None:
            raise ValueError('Worker options require a parallel storage backend')
        from .backends import backend_scope
        with backend_scope(selection) as backend:yield backend

@contextmanager
def ordered_records(engine,function,items):
    if isinstance(engine,ParallelNative):
        with engine._ordered(function,items) as values:yield values
    else:
        yield (function(item,engine) for item in items)
