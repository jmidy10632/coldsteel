"""Research S2V/CMAC + CTR adaptation to the new 128-bit block primitive.

Generic construction mechanics follow RFC 5297 and are checked with its AES
control vector. The COLDSTEEL substitution is not standardized AES-SIV.
"""
import hmac
from struct import pack
import weakref

from .core import COLDSTEELUFN,DESCRIPTOR,KEY_SIZE,kmac,require_bytes

TAG_SIZE = 16
MAX_RECORD_BYTES = 65536
MAX_AAD_BYTES = 1 << 20


class InvalidCiphertext(ValueError):
    """Authentication, format or context verification failed."""


def xor(a,b):
    return bytes(x ^ y for x,y in zip(a,b,strict=True))


def double(block):
    x = int.from_bytes(block,'big')
    return (((x << 1) & ((1 << 128)-1)) ^ (0x87*(x >> 127))).to_bytes(16,'big')


class _CMAC:
    def __init__(self,encrypt,digest_override=None):
        self.encrypt = encrypt
        self._digest_override = digest_override
        if digest_override is None:
            self.k1 = double(encrypt(bytes(16)))
            self.k2 = double(self.k1)
    def digest(self,message):
        if self._digest_override is not None:
            return self._digest_override(message)
        if message and len(message) % 16 == 0:
            prefix,last = message[:-16],xor(message[-16:],self.k1)
        else:
            boundary = (len(message)//16)*16
            prefix,tail = message[:boundary],message[boundary:]
            last = xor(tail+b'\x80'+bytes(15-len(tail)),self.k2)
        state = bytes(16)
        for offset in range(0,len(prefix),16):
            state = self.encrypt(xor(state,prefix[offset:offset+16]))
        return self.encrypt(xor(state,last))


class _SIVCore:
    """Internal generic engine; separate AES control injection exists in tests."""
    def __init__(self,mac_encrypt,ctr_encrypt,*,mac_digest=None,ctr_encrypt_many=None):
        self.cmac = _CMAC(mac_encrypt,mac_digest)
        self.ctr_encrypt = ctr_encrypt
        self.ctr_encrypt_many = ctr_encrypt_many
    def _tag(self,plaintext,aad):
        d = self.cmac.digest(bytes(16))
        for component in aad:
            d = xor(double(d),self.cmac.digest(component))
        if len(plaintext) >= 16:
            final = plaintext[:-16]+xor(plaintext[-16:],d)
        else:
            final = xor(double(d),plaintext+b'\x80'+bytes(15-len(plaintext)))
        return self.cmac.digest(final)
    def _ctr(self,data,tag):
        iv = bytearray(tag)
        iv[8] &= 0x7f
        iv[12] &= 0x7f
        counter = int.from_bytes(iv,'big')
        if self.ctr_encrypt_many is not None:
            count = (len(data)+15)//16
            if not count:
                return b''
            counters = b''.join((counter+i).to_bytes(16,'big') for i in range(count))
            stream = self.ctr_encrypt_many(counters)
            if len(stream) != len(counters):
                raise RuntimeError('Backend returned an incorrect batch length')
            return bytes(a ^ b for a,b in zip(data,stream))
        result = bytearray()
        for offset in range(0,len(data),16):
            part = data[offset:offset+16]
            stream = self.ctr_encrypt(counter.to_bytes(16,'big'))
            result.extend(a ^ b for a,b in zip(part,stream))
            counter += 1
        return bytes(result)
    @staticmethod
    def _aad(components):
        if isinstance(components,(bytes,bytearray,memoryview)):
            raise TypeError('aad must be a sequence of byte strings')
        values = []
        total = 0
        for component in components:
            if len(values) == 126:
                raise ValueError('Too many associated-data components')
            value = require_bytes(component,'associated data')
            total += len(value)
            if total > MAX_AAD_BYTES:
                raise ValueError('Associated data exceeds reference limit')
            values.append(value)
        return tuple(values)
    def seal(self,plaintext,aad=()):
        p = require_bytes(plaintext,'plaintext')
        if len(p) > MAX_RECORD_BYTES:
            raise ValueError('Record exceeds reference limit')
        values = self._aad(aad)
        tag = self._tag(p,values)
        return tag+self._ctr(p,tag)
    def open(self,record,aad=()):
        data = require_bytes(record,'record')
        if not TAG_SIZE <= len(data) <= TAG_SIZE+MAX_RECORD_BYTES:
            raise InvalidCiphertext('Ciphertext verification failed')
        values = self._aad(aad)
        tag = data[:16]
        plaintext = self._ctr(data[16:],tag)
        if not hmac.compare_digest(tag,self._tag(plaintext,values)):
            raise InvalidCiphertext('Ciphertext verification failed')
        return plaintext


class SIV(_SIVCore):
    """Experimental authenticated records; a 256-bit root drives two key domains."""
    def __init__(self,key,context=b'',*,backend='python'):
        root = require_bytes(key,'key',KEY_SIZE)
        ctx = require_bytes(context,'context')
        if len(ctx) > 4096:
            raise ValueError('Context exceeds reference limit')
        encoded = DESCRIPTOR+pack('>I',len(ctx))+ctx
        custom = b'COLDSTEEL-UFN-SIV-keys-v1'
        mac_key = kmac(root,b'MAC\x00'+encoded,custom)
        ctr_key = kmac(root,b'CTR\x00'+encoded,custom)
        from .backends import Backend
        self._owns_backend = not isinstance(backend,Backend)
        self._backend = Backend(backend) if self._owns_backend else backend
        self.closed = False
        try:
            self._mac_cipher,self._ctr_cipher = self._backend.ciphers(mac_key,ctr_key)
            super().__init__(self._mac_cipher.encrypt_block,self._ctr_cipher.encrypt_block,
                             mac_digest=getattr(self._mac_cipher,'cmac_digest',None),
                             ctr_encrypt_many=getattr(self._ctr_cipher,'encrypt_blocks',None))
        except BaseException:
            if self._owns_backend:self._backend.close()
            raise
        self._finalizer = weakref.finalize(self,_release,self._backend,
                                          (self._mac_cipher,self._ctr_cipher),self._owns_backend)
    def _ensure(self):
        if self.closed:raise RuntimeError('SIV context is closed')
        self._backend._ensure()
    def seal(self,plaintext,aad=()):
        self._ensure();return super().seal(plaintext,aad)
    def open(self,record,aad=()):
        self._ensure();return super().open(record,aad)
    def close(self):
        if not self.closed:
            self._finalizer();self.closed=True
    def __enter__(self):self._ensure();return self
    def __exit__(self,*exc):self.close()


def _release(backend,resources,owned):
    backend.release(resources)
    if owned:backend.close()
