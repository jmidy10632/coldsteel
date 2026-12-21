# SPDX-License-Identifier: Apache-2.0
"""Candidate platform discovery; GPU devices only, no CPU substitution."""
import ctypes as c
import hashlib,os,platform,stat
from pathlib import Path

VENDORS={'intel':0x8086,'amd':0x1002}
def load_opencl():
    if os.name=='nt':
        library=c.WinDLL('OpenCL.dll',winmode=0x00000800)
        return library,dict(loader='Windows system OpenCL.dll')
    if platform.system()=='Darwin':
        if platform.machine().lower()!='arm64':raise RuntimeError('Apple candidate requires native ARM Python')
        library=c.CDLL('/System/Library/Frameworks/OpenCL.framework/OpenCL',mode=os.RTLD_NOW|os.RTLD_LOCAL)
        return library,dict(loader='Apple system OpenCL.framework')
    if platform.system()!='Linux' or platform.machine().lower() not in ('x86_64','amd64'):
        raise RuntimeError('Candidate supports Windows/Linux x86-64 only')
    for name in ('/usr/lib/x86_64-linux-gnu/libOpenCL.so.1','/lib/x86_64-linux-gnu/libOpenCL.so.1'):
        path=Path(name)
        if not path.exists():continue
        path=path.resolve(strict=True);info=path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:raise RuntimeError('A root-owned non-writable system OpenCL loader is required')
        return c.CDLL(str(path),mode=os.RTLD_NOW|os.RTLD_LOCAL),dict(loader=str(path),loader_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    raise RuntimeError('System OpenCL ICD loader is missing')

def check(code,operation):
    if code:raise RuntimeError(operation+': OpenCL status '+str(code))
def bind_discovery(cl):
    p,u,z,q,i=c.c_void_p,c.c_uint,c.c_size_t,c.c_ulonglong,c.c_int
    for name,args in (
        ('clGetPlatformIDs',[u,c.POINTER(p),c.POINTER(u)]),
        ('clGetDeviceIDs',[p,q,u,c.POINTER(p),c.POINTER(u)]),
        ('clGetPlatformInfo',[p,u,z,p,c.POINTER(z)]),
        ('clGetDeviceInfo',[p,u,z,p,c.POINTER(z)])):
        function=getattr(cl,name);function.argtypes=args;function.restype=i
def info(cl,handle,field,scalar=None,platform_info=False):
    function=cl.clGetPlatformInfo if platform_info else cl.clGetDeviceInfo
    if scalar:
        value=scalar();check(function(handle,field,c.sizeof(value),c.byref(value),None),'query scalar');return value.value
    size=c.c_size_t();check(function(handle,field,0,None,c.byref(size)),'query size')
    if not 0<size.value<=1048576:raise RuntimeError('Invalid OpenCL property size')
    value=c.create_string_buffer(size.value);check(function(handle,field,size.value,value,None),'query text')
    return value.value.decode('utf-8',errors='replace')
def enumerate_gpus(cl,vendor='any'):
    vendor=vendor.lower()
    if vendor not in ('any',*VENDORS):raise ValueError('Vendor must be intel, amd or any')
    bind_discovery(cl);count=c.c_uint();code=cl.clGetPlatformIDs(0,None,c.byref(count))
    if code==-1001:return []
    check(code,'enumerate OpenCL platforms')
    if not count.value:return []
    if count.value>32:raise RuntimeError('Unreasonable platform count')
    platforms=(c.c_void_p*count.value)();check(cl.clGetPlatformIDs(count.value,platforms,None),'get platforms')
    result=[]
    for platform_id in platforms:
        platform_name=info(cl,platform_id,0x0902,platform_info=True);platform_vendor=info(cl,platform_id,0x0903,platform_info=True)
        n=c.c_uint();code=cl.clGetDeviceIDs(platform_id,4,0,None,c.byref(n))
        if code==-1:continue
        check(code,'enumerate GPU devices')
        if not n.value:continue
        if n.value>32:raise RuntimeError('Unreasonable GPU count')
        devices=(c.c_void_p*n.value)();check(cl.clGetDeviceIDs(platform_id,4,n.value,devices,None),'get GPU devices')
        for device in devices:
            kind=info(cl,device,0x1000,c.c_ulonglong);vendor_id=info(cl,device,0x1001,c.c_uint)
            if not kind&4 or kind&2:continue
            if vendor!='any' and vendor_id!=VENDORS[vendor]:continue
            if not info(cl,device,0x1027,c.c_uint):continue
            result.append(dict(platform_handle=platform_id,device_handle=device,metadata=dict(
                platform=platform_name,platform_vendor=platform_vendor,device=info(cl,device,0x102b),vendor=info(cl,device,0x102c),vendor_id=vendor_id,device_type=kind,
                driver=info(cl,device,0x102d),opencl=info(cl,device,0x102f),opencl_c=info(cl,device,0x103d),
                compiler_available=bool(info(cl,device,0x1028,c.c_uint)),compute_units=info(cl,device,0x1002,c.c_uint))))
    return result
def public_catalog(rows):return [dict(index=i,**row['metadata']) for i,row in enumerate(rows)]
