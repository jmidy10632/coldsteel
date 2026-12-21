// SPDX-License-Identifier: Apache-2.0
// Exact fixed-profile implementation. Public validation inputs only so far.
__constant ulong RC[24] = {
  0x0000000000000001UL,0x0000000000008082UL,0x800000000000808aUL,0x8000000080008000UL,
  0x000000000000808bUL,0x0000000080000001UL,0x8000000080008081UL,0x8000000000008009UL,
  0x000000000000008aUL,0x0000000000000088UL,0x0000000080008009UL,0x000000008000000aUL,
  0x000000008000808bUL,0x800000000000008bUL,0x8000000000008089UL,0x8000000000008003UL,
  0x8000000000008002UL,0x8000000000000080UL,0x000000000000800aUL,0x800000008000000aUL,
  0x8000000080008081UL,0x8000000000008080UL,0x0000000080000001UL,0x8000000080008008UL
};
__constant uint RHO[25] = {
  0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14
};
__constant uchar DESC[12] = {0,1,0,128,1,0,0,48,0,80,0,64};

inline void keccak_f(ulong a[25]) {
  ulong c[5],d[5],b[25];
  for (uint r=0;r<24;r++) {
    for (uint x=0;x<5;x++) c[x]=a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20];
    for (uint x=0;x<5;x++) d[x]=c[(x+4)%5]^rotate(c[(x+1)%5],(ulong)1);
    for (uint y=0;y<5;y++) for (uint x=0;x<5;x++) {
      uint i=x+5*y;
      b[y+5*((2*x+3*y)%5)]=rotate(a[i]^d[x],(ulong)RHO[i]);
    }
    for (uint y=0;y<5;y++) for (uint x=0;x<5;x++)
      a[x+5*y]=b[x+5*y]^((~b[(x+1)%5+5*y])&b[(x+2)%5+5*y]);
    a[0]^=RC[r];
  }
}
inline void xor_byte(ulong a[25],uint i,uchar v) {
  a[i>>3]^=((ulong)v)<<((i&7)*8);
}
inline uchar lane_byte(ulong a[25],uint i) {
  return (uchar)(a[i>>3]>>((i&7)*8));
}

// Two full 136-byte blocks: cSHAKE public prelude, then byte-padded key.
static inline void prefix_for_key(__global const uchar *pads,__global ulong *prefix) {
  ulong a[25];
  for (uint i=0;i<25;i++) a[i]=0;
  for (uint block=0;block<2;block++) {
    for (uint i=0;i<136;i++) xor_byte(a,i,pads[block*136+i]);
    keccak_f(a);
  }
  for (uint i=0;i<25;i++) prefix[i]=a[i];
}

__kernel void init_prefix(__global const uchar *pads,__global ulong *prefix) {
  prefix_for_key(pads,prefix);
}
__kernel void init_prefix_many(__global const uchar *pads,__global ulong *prefix,uint count) {
  size_t id=get_global_id(0);
  if (id>=count) return;
  prefix_for_key(pads+id*272,prefix+id*25);
}

inline void finish_kmac(ulong a[25],uint message_bytes) {
  // right_encode(256) = 01 00 02; KMAC output is always 32 bytes,
  // even when the Feistel caller subsequently selects only six or ten.
  xor_byte(a,message_bytes,1);
  xor_byte(a,message_bytes+1,0);
  xor_byte(a,message_bytes+2,2);
  // cSHAKE domain suffix 00 followed by pad10*1, packed LSB first.
  xor_byte(a,message_bytes+3,0x04);
  xor_byte(a,135,0x80);
  keccak_f(a);
}

__kernel void kmac_probe(__global const ulong *prefix,
                         __global const uchar *input,__global uchar *output,
                         uint message_bytes,uint count) {
  size_t id=get_global_id(0);
  if (id>=count) return;
  ulong a[25];
  for (uint i=0;i<25;i++) a[i]=prefix[i];
  for (uint i=0;i<message_bytes;i++) xor_byte(a,i,input[id*32+i]);
  finish_kmac(a,message_bytes);
  for (uint i=0;i<32;i++) output[id*32+i]=lane_byte(a,i);
}

static inline void crypt_blocks_for_prefix(__global const ulong *prefix,
                               __global const uchar *input,
                               __global uchar *output,uint count,uint decrypt) {
  size_t id=get_global_id(0);
  if (id>=count) return;
  uchar left[10],right[10],next[10];
  uint nl=6,nr=10;
  for (uint i=0;i<6;i++) left[i]=input[id*16+i];
  for (uint i=0;i<10;i++) right[i]=input[id*16+6+i];
  for (uint step=0;step<64;step++) {
    uint r=decrypt ? 63-step : step;
    uint ni=decrypt ? nl : nr, no=decrypt ? nr : nl;
    ulong a[25];
    for (uint i=0;i<25;i++) a[i]=prefix[i];
    for (uint i=0;i<12;i++) xor_byte(a,i,DESC[i]);
    xor_byte(a,12,(uchar)(r>>8)); xor_byte(a,13,(uchar)r);
    xor_byte(a,14,0); xor_byte(a,15,(uchar)(ni*8));
    xor_byte(a,16,0); xor_byte(a,17,(uchar)(no*8));
    for (uint i=0;i<ni;i++) xor_byte(a,18+i,decrypt ? left[i] : right[i]);
    finish_kmac(a,18+ni);
    if (!decrypt) {
      for (uint i=0;i<nl;i++) next[i]=left[i]^lane_byte(a,i);
      for (uint i=0;i<nr;i++) left[i]=right[i];
      for (uint i=0;i<nl;i++) right[i]=next[i];
    } else {
      for (uint i=0;i<nr;i++) next[i]=right[i]^lane_byte(a,i);
      for (uint i=0;i<nl;i++) right[i]=left[i];
      for (uint i=0;i<nr;i++) left[i]=next[i];
    }
    uint tmp=nl; nl=nr; nr=tmp;
  }
  for (uint i=0;i<6;i++) output[id*16+i]=left[i];
  for (uint i=0;i<10;i++) output[id*16+6+i]=right[i];
}

__kernel void coldsteel_blocks(__global const ulong *prefix,
                               __global const uchar *input,
                               __global uchar *output,uint count,uint decrypt) {
  crypt_blocks_for_prefix(prefix,input,output,count,decrypt);
}

__kernel void coldsteel_blocks_many(__global const ulong *prefixes,
                                    __global const uchar *key_ids,
                                    __global const uchar *input,
                                    __global uchar *output,uint count,uint key_count) {
  size_t id=get_global_id(0);
  if (id>=count) return;
  uint key_id=key_ids[id];
  if (key_id>=key_count) return;
  crypt_blocks_for_prefix(prefixes+((size_t)key_id)*25,input,output,count,0);
}

// One independent key per dispatch: scalar slot/offset remain uniform.
// The shared complete-round function and prefix layout are unchanged.
__kernel void coldsteel_blocks_key(__global const ulong *prefixes,
                                   __global const uchar *input,
                                   __global uchar *output,uint count,
                                   uint key_index,uint key_count,uint block_offset) {
  if (key_index>=key_count) return;
  crypt_blocks_for_prefix(prefixes+((size_t)key_index)*25,
                          input+((size_t)block_offset)*16,
                          output+((size_t)block_offset)*16,count,0);
}
