# SPDX-License-Identifier: Apache-2.0
"""Windows handle operations for bounded journal staging and cleanup."""
from contextlib import contextmanager
import ctypes as c
from ctypes import wintypes as w
import msvcrt
import os
from pathlib import Path

if os.name!='nt':raise OSError('Journal prototype requires Windows')
k=c.WinDLL('kernel32',use_last_error=True)
P=c.c_void_p;D=w.DWORD;B=w.BOOL;Z=c.c_size_t
for name,args,ret in (
    ('CreateFileW',[w.LPCWSTR,D,D,P,D,D,P],w.HANDLE),('CloseHandle',[w.HANDLE],B),
    ('GetFileInformationByHandle',[w.HANDLE,P],B),('SetFileInformationByHandle',[w.HANDLE,c.c_int,P,D],B),
    ('CreateJobObjectW',[P,w.LPCWSTR],w.HANDLE),('SetInformationJobObject',[w.HANDLE,c.c_int,P,D],B),
    ('AssignProcessToJobObject',[w.HANDLE,w.HANDLE],B),('GetDriveTypeW',[w.LPCWSTR],D),
    ('GetVolumeInformationW',[w.LPCWSTR,w.LPWSTR,D,P,P,P,w.LPWSTR,D],B)):
    fn=getattr(k,name);fn.argtypes=args;fn.restype=ret

INVALID=P(-1).value
READ=0x80000000;WRITE=0x40000000;DELETE=0x10000;ATTR=0x80
REPARSE=0x400;DIRECTORY=0x10

class Info(c.Structure):
    _fields_=[('attributes',D),('created',w.FILETIME),('accessed',w.FILETIME),('written',w.FILETIME),
        ('volume',D),('size_high',D),('size_low',D),('links',D),('index_high',D),('index_low',D)]

def check(result):
    if not result:raise c.WinError(c.get_last_error())
    return result

def close(handle):
    if handle is not None:check(k.CloseHandle(handle))

def canonical(path):
    raw=os.fspath(path)
    if raw.startswith('\\\\?\\'):
        raw=raw[4:]
        if len(raw)<3 or raw[1:3]!=':\\':raise ValueError('Journal paths require a local drive')
    result=Path(os.path.abspath(raw))
    if not result.drive or str(result).startswith(('\\\\','\\?\\')):
        raise ValueError('Journal paths require a local drive')
    return result

def native_name(path):return '\\\\?\\'+str(canonical(path))

def io_path(path):return Path(native_name(path))

def require_local_ntfs(path):
    anchor=canonical(path).anchor;filesystem=c.create_unicode_buffer(32)
    if k.GetDriveTypeW(anchor)!=3:raise ValueError('Journal prototype requires a fixed local NTFS volume')
    check(k.GetVolumeInformationW(anchor,None,0,None,None,None,filesystem,len(filesystem)))
    if filesystem.value.upper()!='NTFS':raise ValueError('Journal prototype supports NTFS file identities only')

def open_handle(path,access=ATTR,share=3,creation=3,directory=False):
    handle=k.CreateFileW(native_name(path),access,share,None,creation,0x00200000|(0x02000000 if directory else 0),None)
    if handle==INVALID:raise c.WinError(c.get_last_error())
    return handle

def information(handle):
    value=Info();check(k.GetFileInformationByHandle(handle,c.byref(value)))
    if value.attributes&REPARSE:raise ValueError('Reparse objects are not permitted')
    return value

def identity(handle):
    value=information(handle)
    return [value.volume,value.index_high,value.index_low,value.created.dwHighDateTime,value.created.dwLowDateTime]

def regular(handle):
    value=information(handle)
    if value.attributes&DIRECTORY or value.links!=1:raise ValueError('Expected a regular, singly linked file')
    return identity(handle)

@contextmanager
def directory_chain(path):
    """Reject reparse ancestors and deny their rename while handles are held."""
    path=canonical(path);handles=[]
    try:
        current=Path(path.anchor)
        for part in (None,*path.parts[1:]):
            if part is not None:current=current/part
            # FILE_READ_ATTRIBUTES alone does not pin a directory against
            # rename on current Windows. FILE_LIST_DIRECTORY participates in
            # delete sharing; omit FILE_SHARE_DELETE while holding this chain.
            handle=open_handle(current,access=ATTR|1,directory=True);handles.append(handle)
            if not information(handle).attributes&DIRECTORY:raise ValueError('Expected a directory')
        yield identity(handles[-1])
    finally:
        for handle in reversed(handles):close(handle)

def create_file(path):
    handle=open_handle(path,READ|WRITE|DELETE,0,1)
    try:
        regular(handle)
        fd=msvcrt.open_osfhandle(handle,os.O_RDWR|os.O_BINARY)
    except BaseException:close(handle);raise
    return os.fdopen(fd,'w+b')

def file_handle(writer):return msvcrt.get_osfhandle(writer.fileno())

def delete_handle(handle):
    flag=B(True)
    check(k.SetFileInformationByHandle(handle,4,c.byref(flag),c.sizeof(flag)))

class Rename(c.Structure):
    _fields_=[('replace',B),('root',w.HANDLE),('length',D),('name',w.WCHAR*1)]

def rename_handle(handle,destination,overwrite):
    encoded=native_name(destination).encode('utf-16-le')
    buffer=c.create_string_buffer(Rename.name.offset+len(encoded)+2)
    header=c.cast(buffer,c.POINTER(Rename)).contents
    header.replace=bool(overwrite);header.root=None;header.length=len(encoded)
    c.memmove(c.addressof(buffer)+Rename.name.offset,encoded,len(encoded))
    check(k.SetFileInformationByHandle(handle,3,buffer,len(buffer)))

def remove_registered(path,expected):
    """Unlink the opened matching object, never a replacement found by name."""
    try:handle=open_handle(path,DELETE|ATTR,0)
    except OSError as error:
        if error.winerror in (2,3):return 'missing'
        if error.winerror in (5,32,33):return 'busy-or-denied'
        raise
    try:
        try:actual=regular(handle)
        except ValueError:return 'unsafe-object'
        if expected is None or actual!=expected:return 'identity-mismatch'
        delete_handle(handle);return 'removed'
    finally:close(handle)

class BasicLimits(c.Structure):
    _fields_=[('process_time',c.c_longlong),('job_time',c.c_longlong),('flags',D),('min_working',Z),
        ('max_working',Z),('active_limit',D),('affinity',Z),('priority',D),('scheduling',D)]
class IOCounters(c.Structure):
    _fields_=[(name,c.c_ulonglong) for name in ('read_ops','write_ops','other_ops','read_bytes','write_bytes','other_bytes')]
class ExtendedLimits(c.Structure):
    _fields_=[('basic',BasicLimits),('io',IOCounters),('process_memory',Z),('job_memory',Z),('peak_process',Z),('peak_job',Z)]

class HelperJob:
    def __init__(self):
        self.handle=check(k.CreateJobObjectW(None,None))
        limits=ExtendedLimits();limits.basic.flags=0x2000
        try:check(k.SetInformationJobObject(self.handle,9,c.byref(limits),c.sizeof(limits)))
        except BaseException:close(self.handle);self.handle=None;raise
    def add(self,process):
        # The retained native process handle identifies this child exactly;
        # looking it up again by PID would allow PID-reuse races.
        check(k.AssignProcessToJobObject(self.handle,int(process._handle)))
    def close(self):
        if self.handle is not None:close(self.handle);self.handle=None
