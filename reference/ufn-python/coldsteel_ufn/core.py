"""COLDSTEEL-UFN v0.1 research profile: 128/256, alternating 48/80, 64 rounds.

KMAC256 is the keyed round-function control. This is an experimental reference,
not a reviewed deployment primitive or a side-channel-protected implementation.
"""
from struct import pack

from Crypto.Hash import KMAC256

BLOCK_SIZE = 16
KEY_SIZE = 32
ROUNDS = 64
PROFILE = 'COLDSTEEL-UFN-128-256-48-80-R64-v1'
DESCRIPTOR = pack('>6H',1,128,256,48,80,ROUNDS)
SCHEDULE_CUSTOM = b'COLDSTEEL-UFN-round-keys-v1'
ROUND_CUSTOM = b'COLDSTEEL-UFN-round-F-v1'


def require_bytes(value,name,length=None):
    if not isinstance(value,(bytes,bytearray,memoryview)):
        raise TypeError(name+' must be bytes-like')
    result = bytes(value)
    if length is not None and len(result) != length:
        raise ValueError(f'{name} must contain exactly {length} bytes')
    return result


def kmac(key,data,custom,length=32):
    return KMAC256.new(key=key,data=data,custom=custom,mac_len=length).digest()


class COLDSTEELUFN:
    """Fixed experimental block profile. No configurable/reduced-round API."""
    block_size = BLOCK_SIZE
    key_size = KEY_SIZE
    profile = PROFILE

    def __init__(self,key):
        root = require_bytes(key,'key',KEY_SIZE)
        # One operative PRF key, then disjoint round-index/width domains. This
        # avoids an invented short recurrence and 64 separate key slots.
        self._function_key = kmac(root,DESCRIPTOR,SCHEDULE_CUSTOM,KEY_SIZE)

    def _f(self,index,branch,output_bytes):
        expected_input,expected_output = (10,6) if index % 2 == 0 else (6,10)
        if len(branch) != expected_input or output_bytes != expected_output:
            raise ValueError('Internal branch-width mismatch')
        message = DESCRIPTOR+pack('>3H',index,len(branch)*8,output_bytes*8)+branch
        # Fixed 256-bit KMAC result, then public truncation. Some APIs impose a
        # minimum MAC length greater than the six-byte contracting output.
        return kmac(self._function_key,message,ROUND_CUSTOM)[:output_bytes]

    def encrypt_block(self,plaintext):
        block = require_bytes(plaintext,'block',BLOCK_SIZE)
        left,right = block[:6],block[6:]
        for r in range(ROUNDS):
            mask = self._f(r,right,len(left))
            left,right = right,bytes(a ^ b for a,b in zip(left,mask,strict=True))
        return left+right

    def decrypt_block(self,ciphertext):
        block = require_bytes(ciphertext,'block',BLOCK_SIZE)
        left,right = block[:6],block[6:]
        for r in range(ROUNDS-1,-1,-1):
            mask = self._f(r,left,len(right))
            left,right = bytes(a ^ b for a,b in zip(right,mask,strict=True)),left
        return left+right
