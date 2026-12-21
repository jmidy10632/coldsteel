"""Experimental immutable files and sector records, with verified output release.

No disk driver, persistent rollback anchor, key store or obfuscation transport.
"""
from contextlib import contextmanager
from functools import partial
import os
from pathlib import Path
import struct
import tempfile

from .core import DESCRIPTOR,KEY_SIZE,kmac,require_bytes
from .modes import SIV,InvalidCiphertext
from .backends import backend_scope
from .parallel import ParallelNative,storage_scope,ordered_records
from .filesystem import io_path

MAGIC = b'CSUFN001'
HEADER = struct.Struct('>8sHHI16sQ')
FORMAT_VERSION = 1
LOCAL_SUITE = 1
CHUNK_SIZES = (4096,16384,65536)
MAX_FILE_BYTES = 1 << 30  # Parser/work guard for this slow reference, not a security bound.
FILE_CUSTOM = b'COLDSTEEL-UFN-file-keys-v1'
SECTOR_CUSTOM = b'COLDSTEEL-UFN-sector-key-v1'
MAX_SECTORS_PER_BATCH = 4096


def _file_context(root,header,label,index=0,*,backend='python'):
    key = kmac(root,DESCRIPTOR+header+label+struct.pack('>Q',index),FILE_CUSTOM)
    return SIV(key,context=b'file/'+label,backend=backend)


def _same_path(source,destination):
    src,dst = Path(source).resolve(),Path(destination).resolve()
    if src == dst:
        return True
    return dst.exists() and os.path.samefile(src,dst)


@contextmanager
def _staged_output(destination,overwrite):
    target = Path(destination)
    if target.exists() and not overwrite:
        raise FileExistsError(target)
    handle = tempfile.NamedTemporaryFile(mode='w+b',prefix='.coldsteel-',suffix='.tmp',dir=target.parent,delete=False)
    temporary = Path(handle.name)
    try:
        yield handle
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
        if overwrite:
            os.replace(temporary,target)
        elif os.name == 'nt':
            # Windows rename refuses an existing destination. Both paths are
            # siblings, so publication stays on one filesystem without needing
            # hard-link privileges (which some Windows sandboxes disallow).
            os.rename(temporary,target)
        else:
            # Hard-link publication is atomic and refuses an existing target;
            # unlike a check followed by replace, it cannot race into overwrite.
            os.link(temporary,target)
            temporary.unlink()
    finally:
        if not handle.closed:
            handle.close()
        if temporary.exists():
            temporary.unlink()


def _input_records(incoming,size,chunk_size,*,decrypt):
    remaining = size
    for index in range((size+chunk_size-1)//chunk_size):
        wanted = min(chunk_size,remaining)
        payload = incoming.read(wanted+(16 if decrypt else 0))
        if not decrypt and len(payload) != wanted:
            raise OSError('Input changed while encrypting')
        yield index,wanted,payload
        remaining -= wanted


def _file_record(item,backend,*,root,header,decrypt):
    index,wanted,payload = item
    with _file_context(root,header,b'record',index,backend=backend) as ctx:
        aad = (header,struct.pack('>QI',index,wanted))
        result = ctx.open(payload,aad) if decrypt else ctx.seal(payload,aad)
    if len(result) != wanted+(0 if decrypt else 16):
        raise InvalidCiphertext('Ciphertext verification failed')
    return result


def encrypt_file(source,destination,key,chunk_size=4096,overwrite=False,*,backend='python',workers=None,max_in_flight=None,journal=None):
    source,destination=io_path(source),io_path(destination)
    root = require_bytes(key,'key',KEY_SIZE)
    if chunk_size not in CHUNK_SIZES:
        raise ValueError('Unsupported reference chunk size')
    if _same_path(source,destination):
        raise ValueError('Input and output must be different files')
    with storage_scope(backend,workers=workers,max_in_flight=max_in_flight) as engine, open(source,'rb') as incoming:
        coordinator = engine.coordinator if isinstance(engine,ParallelNative) else engine
        size = os.fstat(incoming.fileno()).st_size
        if size > MAX_FILE_BYTES:
            raise ValueError('File exceeds reference size guard')
        file_id = os.urandom(16)
        header = HEADER.pack(MAGIC,FORMAT_VERSION,LOCAL_SUITE,chunk_size,file_id,size)
        with _file_context(root,header,b'header',backend=coordinator) as ctx:
            header_tag = ctx.seal(b'',(header,))
        count = (size+chunk_size-1)//chunk_size
        with (_staged_output(destination,overwrite) if journal is None else journal.staged_output(destination,overwrite)) as outgoing:
            outgoing.write(header+header_tag)
            operation = partial(_file_record,root=root,header=header,decrypt=False)
            with ordered_records(engine,operation,_input_records(incoming,size,chunk_size,decrypt=False)) as records:
                for record in records:
                    outgoing.write(record)
            if incoming.read(1):
                raise OSError('Input changed while encrypting')
            with _file_context(root,header,b'complete',backend=coordinator) as ctx:
                complete = ctx.seal(b'',(header,struct.pack('>Q',count)))
            outgoing.write(complete)


def decrypt_file(source,destination,key,overwrite=False,*,backend='python',workers=None,max_in_flight=None,journal=None):
    source,destination=io_path(source),io_path(destination)
    root = require_bytes(key,'key',KEY_SIZE)
    if _same_path(source,destination):
        raise ValueError('Input and output must be different files')
    with storage_scope(backend,workers=workers,max_in_flight=max_in_flight) as engine, open(source,'rb') as incoming:
        coordinator = engine.coordinator if isinstance(engine,ParallelNative) else engine
        header = incoming.read(HEADER.size)
        if len(header) != HEADER.size:
            raise InvalidCiphertext('Ciphertext verification failed')
        magic,version,suite,chunk_size,file_id,size = HEADER.unpack(header)
        if (magic != MAGIC or version != FORMAT_VERSION or suite != LOCAL_SUITE
                or chunk_size not in CHUNK_SIZES or size > MAX_FILE_BYTES):
            raise InvalidCiphertext('Ciphertext verification failed')
        with _file_context(root,header,b'header',backend=coordinator) as ctx:
            ctx.open(incoming.read(16),(header,))
        count = (size+chunk_size-1)//chunk_size
        # No final plaintext destination is published until every record,
        # completion tag and EOF have been verified. Temporary ACLs inherit
        # from the destination directory; this is not a secure-storage service.
        with (_staged_output(destination,overwrite) if journal is None else journal.staged_output(destination,overwrite)) as outgoing:
            operation = partial(_file_record,root=root,header=header,decrypt=True)
            with ordered_records(engine,operation,_input_records(incoming,size,chunk_size,decrypt=True)) as records:
                for plaintext in records:
                    outgoing.write(plaintext)
            with _file_context(root,header,b'complete',backend=coordinator) as ctx:
                ctx.open(incoming.read(16),(header,struct.pack('>Q',count)))
            if incoming.read(1):
                raise InvalidCiphertext('Ciphertext verification failed')


def _sector_context(key,volume_id,lba,generation,size,*,backend='python'):
    root = require_bytes(key,'key',KEY_SIZE)
    volume = require_bytes(volume_id,'volume_id',16)
    if type(lba) is not int or type(generation) is not int or not 0 <= lba < 1 << 64 or not 0 <= generation < 1 << 64:
        raise ValueError('Sector numbers/generations must be unsigned 64-bit integers')
    if size not in (512,4096):
        raise ValueError('Sector plaintext must contain 512 or 4096 bytes')
    aad = DESCRIPTOR+volume+struct.pack('>QQI',lba,generation,size)
    derived = kmac(root,aad,SECTOR_CUSTOM)
    return SIV(derived,context=b'sector/v1',backend=backend),aad


def seal_sector(key,volume_id,lba,generation,plaintext,*,backend='python'):
    p = require_bytes(plaintext,'plaintext')
    with backend_scope(backend) as engine:
        ctx,aad = _sector_context(key,volume_id,lba,generation,len(p),backend=engine)
        with ctx:
            return struct.pack('>Q',generation)+ctx.seal(p,(aad,))


def open_sector(key,volume_id,lba,expected_generation,record,*,backend='python'):
    data = require_bytes(record,'record')
    if len(data) not in (512+24,4096+24):
        raise InvalidCiphertext('Ciphertext verification failed')
    generation = struct.unpack('>Q',data[:8])[0]
    if generation != expected_generation:
        raise InvalidCiphertext('Ciphertext verification failed')
    # expected_generation must come from trusted external freshness state.
    with backend_scope(backend) as engine:
        ctx,aad = _sector_context(key,volume_id,lba,expected_generation,len(data)-24,backend=engine)
        with ctx:
            return ctx.open(data[8:],(aad,))


def _sector_requests(requests,*,decrypt):
    seen = set()
    for index,item in enumerate(requests):
        if index == MAX_SECTORS_PER_BATCH:
            raise ValueError('Sector batch exceeds the 4096-sector reference limit')
        if not isinstance(item,(tuple,list)) or len(item) != 3:
            raise TypeError('Each sector request must be (lba, generation, bytes)')
        lba,generation,data = item
        if type(lba) is not int or type(generation) is not int or not 0 <= lba < 1 << 64 or not 0 <= generation < 1 << 64:
            raise ValueError('Sector numbers/generations must be unsigned 64-bit integers')
        if lba in seen:
            raise ValueError('A sector batch must contain distinct logical block addresses')
        seen.add(lba)
        data = require_bytes(data,'record' if decrypt else 'plaintext')
        if decrypt:
            if len(data) not in (512+24,4096+24):raise InvalidCiphertext('Ciphertext verification failed')
        elif len(data) not in (512,4096):
            raise ValueError('Sector plaintext must contain 512 or 4096 bytes')
        yield lba,generation,data


def _sector_record(item,backend,*,root,volume,decrypt):
    lba,generation,data = item
    if decrypt:return open_sector(root,volume,lba,generation,data,backend=backend)
    return seal_sector(root,volume,lba,generation,data,backend=backend)


def _sector_batch(key,volume_id,requests,*,decrypt,backend,workers,max_in_flight):
    root = require_bytes(key,'key',KEY_SIZE)
    volume = require_bytes(volume_id,'volume_id',16)
    operation = partial(_sector_record,root=root,volume=volume,decrypt=decrypt)
    with storage_scope(backend,workers=workers,max_in_flight=max_in_flight) as engine:
        with ordered_records(engine,operation,_sector_requests(requests,decrypt=decrypt)) as values:
            # No list is returned until every item is validated/authenticated.
            # This is not an on-disk transaction or durable freshness service.
            return list(values)


def seal_sectors(key,volume_id,requests,*,backend='python',workers=None,max_in_flight=None):
    """Return ordered records for up to 4096 distinct (lba,generation,plaintext) requests."""
    return _sector_batch(key,volume_id,requests,decrypt=False,backend=backend,workers=workers,max_in_flight=max_in_flight)


def open_sectors(key,volume_id,requests,*,backend='python',workers=None,max_in_flight=None):
    """Return ordered plaintexts only after every (lba,expected_generation,record) verifies."""
    return _sector_batch(key,volume_id,requests,decrypt=True,backend=backend,workers=workers,max_in_flight=max_in_flight)
