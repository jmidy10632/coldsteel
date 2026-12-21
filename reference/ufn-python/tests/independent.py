"""Slow independent FIPS-202/SP-800-185 oracle for test-vector cross-checks.

Only Python integer operations; does not import the production package or
PyCryptodome. This is a test oracle, not an optimized/protected crypto backend.
"""
MASK = (1 << 64)-1
RC = [0x0000000000000001,0x0000000000008082,0x800000000000808a,0x8000000080008000,
      0x000000000000808b,0x0000000080000001,0x8000000080008081,0x8000000000008009,
      0x000000000000008a,0x0000000000000088,0x0000000080008009,0x000000008000000a,
      0x000000008000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,
      0x8000000000008002,0x8000000000000080,0x000000000000800a,0x800000008000000a,
      0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
ROT = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]


def rol(x,n):
    return ((x << n) | (x >> (64-n))) & MASK if n else x


def permute(a):
    for constant in RC:
        columns = [a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20] for x in range(5)]
        d = [columns[(x-1) % 5] ^ rol(columns[(x+1) % 5],1) for x in range(5)]
        for y in range(5):
            for x in range(5):
                a[x+5*y] ^= d[x]
        b = [0]*25
        for x in range(5):
            for y in range(5):
                b[y+5*((2*x+3*y) % 5)] = rol(a[x+5*y],ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x+5*y] = b[x+5*y] ^ ((~b[(x+1) % 5+5*y]) & b[(x+2) % 5+5*y])
        a[0] ^= constant


def sponge(message,length,suffix):
    rate = 136
    data = bytearray(message)
    data.append(suffix)
    data.extend(bytes((-len(data)) % rate))
    data[-1] |= 0x80
    state = [0]*25
    for offset in range(0,len(data),rate):
        for lane in range(rate//8):
            state[lane] ^= int.from_bytes(data[offset+8*lane:offset+8*lane+8],'little')
        permute(state)
    output = bytearray()
    while len(output) < length:
        output.extend(b''.join(x.to_bytes(8,'little') for x in state)[:rate])
        if len(output) < length:
            permute(state)
    return bytes(output[:length])


def encode(number,right=False):
    size = max(1,(number.bit_length()+7)//8)
    return number.to_bytes(size,'big')+bytes([size]) if right else bytes([size])+number.to_bytes(size,'big')


def string(value):
    return encode(len(value)*8)+value


def bytepad(value):
    data = encode(136)+value
    return data+bytes((-len(data)) % 136)


def kmac256(key,data,custom,length=32):
    encoded = bytepad(string(b'KMAC')+string(custom))+bytepad(string(key))+data+encode(length*8,True)
    return sponge(encoded,length,0x04)


def encrypt_reference(key,plaintext):
    # These literals intentionally do not import the implementation descriptor.
    descriptor = b'\x00\x01\x00\x80\x01\x00\x00\x30\x00\x50\x00\x40'
    effective = kmac256(key,descriptor,b'COLDSTEEL-UFN-round-keys-v1')
    left,right = int.from_bytes(plaintext[:6],'big'),int.from_bytes(plaintext[6:],'big')
    m,n = 48,80
    trace = []
    for r in range(64):
        branch = right.to_bytes(n//8,'big')
        payload = descriptor+r.to_bytes(2,'big')+n.to_bytes(2,'big')+m.to_bytes(2,'big')+branch
        value = kmac256(effective,payload,b'COLDSTEEL-UFN-round-F-v1')
        mixed = left ^ int.from_bytes(value[:m//8],'big')
        left,right = right,mixed
        m,n = n,m
        if r in (0,1,31,63):
            trace.append({'rounds_completed':r+1,'state_hex':(left.to_bytes(m//8,'big')+right.to_bytes(n//8,'big')).hex()})
    return left.to_bytes(6,'big')+right.to_bytes(10,'big'),trace
