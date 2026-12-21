# SPDX-License-Identifier: Apache-2.0
"""Physical junction fixtures in caller-owned test directories only."""
import ctypes as c
import os,struct
from coldsteel_ufn import journal_windows as win

win.k.DeviceIoControl.argtypes=[win.w.HANDLE,win.D,win.P,win.D,win.P,win.D,win.P,win.P]
win.k.DeviceIoControl.restype=win.B

def create_junction(link,target):
    """Set a real mount-point reparse tag; no shell or elevation fallback."""
    link,target=win.io_path(link),win.canonical(target)
    link.mkdir()
    substitute=('\\??\\'+str(target)).encode('utf-16-le')
    printable=str(target).encode('utf-16-le')
    paths=substitute+b'\0\0'+printable+b'\0\0'
    body=struct.pack('<HHHH',0,len(substitute),len(substitute)+2,len(printable))+paths
    data=struct.pack('<IHH',0xa0000003,len(body),0)+body
    handle=win.open_handle(link,win.WRITE,0,directory=True)
    try:
        buffer=c.create_string_buffer(data);returned=win.D()
        win.check(win.k.DeviceIoControl(handle,0x900a4,buffer,len(data),None,0,c.byref(returned),None))
    except BaseException:
        win.close(handle);os.rmdir(link);raise
    else:win.close(handle)

def remove_junction(link):
    """Remove this junction itself, never recurse through its target."""
    link=win.io_path(link)
    if not link.is_junction():raise ValueError('Expected the physical test junction')
    os.rmdir(link)
