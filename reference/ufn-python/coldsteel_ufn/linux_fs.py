# SPDX-License-Identifier: Apache-2.0
"""Linux x86-64/ext4 descriptor operations for caller-private journal roots."""
import ctypes as c
import errno,fcntl,json,os,stat,sys,uuid
from pathlib import Path

if not sys.platform.startswith('linux'):raise OSError('Linux filesystem adapter requires Linux')
libc=c.CDLL(None,use_errno=True)
class Timestamp(c.Structure):
    _fields_=[('seconds',c.c_int64),('nanoseconds',c.c_uint32),('reserved',c.c_int32)]
class Statx(c.Structure):
    _fields_=[('mask',c.c_uint32),('block_size',c.c_uint32),('attributes',c.c_uint64),
        ('links',c.c_uint32),('uid',c.c_uint32),('gid',c.c_uint32),('mode',c.c_uint16),('spare',c.c_uint16),
        ('inode',c.c_uint64),('size',c.c_uint64),('blocks',c.c_uint64),('attributes_mask',c.c_uint64),
        ('accessed',Timestamp),('born',Timestamp),('changed',Timestamp),('modified',Timestamp),
        ('rdev_major',c.c_uint32),('rdev_minor',c.c_uint32),('dev_major',c.c_uint32),('dev_minor',c.c_uint32),('tail',c.c_byte*112)]
assert c.sizeof(Statx)==256
libc.statx.argtypes=[c.c_int,c.c_char_p,c.c_int,c.c_uint,c.POINTER(Statx)];libc.statx.restype=c.c_int
libc.fstatfs.argtypes=[c.c_int,c.c_void_p];libc.fstatfs.restype=c.c_int
libc.renameat2.argtypes=[c.c_int,c.c_char_p,c.c_int,c.c_char_p,c.c_uint];libc.renameat2.restype=c.c_int

def check(result):
    if result:
        number=c.get_errno();raise OSError(number,os.strerror(number))

def canonical(value):return Path(os.path.abspath(os.fspath(value)))
def identity(fd):
    result=Statx();check(libc.statx(fd,b'',0x1000,0xfff,c.byref(result)))
    info=os.fstat(fd)
    if not result.mask&0x800:raise ValueError('Stable birth timestamps are required')
    return [info.st_dev,info.st_ino,result.born.seconds,result.born.nanoseconds]
def decode(value):
    if value is None:return None
    result=json.loads(value)
    if not isinstance(result,list) or len(result)!=4 or any(type(x) is not int or x<0 or x>=1<<64 for x in result):raise ValueError('Invalid Linux file identity')
    return result
def regular(fd):
    info=os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o077:
        raise ValueError('Need a private, singly linked, caller-owned regular file')
    return identity(fd)
def lock(fd):fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
def rename(source_fd,source,destination_fd,destination,overwrite=False):
    check(libc.renameat2(source_fd,os.fsencode(source),destination_fd,os.fsencode(destination),0 if overwrite else 1))
def filesystem(fd):
    data=c.create_string_buffer(256);check(libc.fstatfs(fd,data))
    return c.cast(data,c.POINTER(c.c_long)).contents.value

class Directory:
    """Retained no-follow chain; all mutations use the final directory fd."""
    def __init__(self,path,private=True):
        self.path=canonical(path);self.fds=[];self.edges=[]
        try:
            current=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC);self.fds.append(current)
            for part in self.path.parts[1:]:
                fd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=current)
                info=os.fstat(fd)
                if info.st_uid not in (0,os.geteuid()) or stat.S_IMODE(info.st_mode)&0o022:
                    os.close(fd);raise ValueError('Ancestors must not be writable by other users/groups')
                self.edges.append((current,part,fd,identity(fd)));self.fds.append(fd);current=fd
            self.fd=current
            info=os.fstat(current)
            if private and (info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o077):raise ValueError('Journal/output roots must be caller-owned mode 0700')
            if filesystem(current)!=0xef53:raise ValueError('Linux journal prototype requires local ext4')
            self.identity=identity(current)
        except BaseException:self.close();raise
    def check(self):
        for parent,name,fd,expected in self.edges:
            info=os.stat(name,dir_fd=parent,follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode) or (info.st_dev,info.st_ino)!=(expected[0],expected[1]) or identity(fd)!=expected:
                raise ValueError('Journal directory chain was detached or replaced')
        info=os.fstat(self.fd)
        if info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o077:raise ValueError('Root privacy changed')
    def open(self,name,flags,mode=0o600):
        self.check();return os.open(name,flags|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,mode,dir_fd=self.fd)
    def close(self):
        for fd in reversed(self.fds):os.close(fd)
        self.fds=[]

def remove_registered(directory,name,expected,quarantine):
    """Capture into a registered private name, recheck identity, then unlink."""
    directory.check()
    try:fd=directory.open(name,os.O_RDONLY)
    except FileNotFoundError:
        try:fd=directory.open(quarantine,os.O_RDONLY);name=quarantine
        except FileNotFoundError:return 'missing'
        except OSError:return 'unsafe-object'
    except OSError:return 'unsafe-object'
    try:
        try:
            lock(fd)
            if regular(fd)!=expected:return 'identity-mismatch'
        except BlockingIOError:return 'active-or-busy'
        except ValueError:return 'unsafe-object'
        if name!=quarantine:
            try:rename(directory.fd,name,directory.fd,quarantine)
            except FileExistsError:return 'quarantine-exists'
        captured=directory.open(quarantine,os.O_RDONLY)
        try:
            if regular(captured)!=expected:return 'quarantine-identity-mismatch'
            # The name is now inside a caller-private root and protected by
            # the attempt lease. Malicious same-UID mutation is out of scope.
            os.unlink(quarantine,dir_fd=directory.fd);os.fsync(directory.fd)
        finally:os.close(captured)
        return 'removed'
    finally:os.close(fd)
