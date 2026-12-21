/* SPDX-License-Identifier: Apache-2.0
 * Fixed-profile COLDSTEEL adapter using pinned PyCryptodome Keccak exports.
 * No private library state layout is assumed. All 64 cipher rounds retained.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define API __declspec(dllexport)
typedef HMODULE cs_module;
typedef wchar_t cs_path_char;
static void *cs_allocate(size_t size) { return HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,size); }
static void cs_release(void *p) { HeapFree(GetProcessHeap(),0,p); }
static cs_module cs_load(const cs_path_char *path) { return LoadLibraryExW(path,NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32); }
static void *cs_symbol(cs_module m,const char *name) { return (void *)GetProcAddress(m,name); }
static void cs_unload(cs_module m) { FreeLibrary(m); }
#else
#include <stdlib.h>
#include <dlfcn.h>
#define API __attribute__((visibility("default")))
typedef void *cs_module;
typedef char cs_path_char;
static void *cs_allocate(size_t size) { return calloc(1,size); }
static void cs_release(void *p) { free(p); }
static cs_module cs_load(const cs_path_char *path) { return path[0]=='/'?dlopen(path,RTLD_NOW|RTLD_LOCAL):NULL; }
static void *cs_symbol(cs_module m,const char *name) { return dlsym(m,name); }
static void cs_unload(cs_module m) { dlclose(m); }
static void cs_zero(void *memory,size_t length) { volatile uint8_t *p=(volatile uint8_t *)memory; while(length--)*p++=0; }
#define SecureZeroMemory cs_zero
#endif

#ifndef CS_SOURCE_SHA256
#define CS_SOURCE_SHA256 "unbound"
#endif
#define GUARD 0x43535546u

typedef int (*init_fn)(void **,size_t,uint8_t);
typedef int (*one_fn)(void *);
typedef int (*absorb_fn)(void *,const uint8_t *,size_t);
typedef int (*squeeze_fn)(const void *,uint8_t *,size_t,uint8_t);
typedef int (*copy_fn)(const void *,void *);
typedef struct {
    uint32_t guard;
    int ready,subkeys;
    cs_module module;
    void *prefix,*scratch;
    init_fn init;
    one_fn destroy,reset;
    absorb_fn absorb;
    squeeze_fn squeeze;
    copy_fn copy;
    uint8_t k1[16],k2[16];
} cipher;

API const char *cs_source_sha256(void) { return CS_SOURCE_SHA256; }
API unsigned cs_abi_version(void) { return 2; }
API unsigned cs_path_encoding(void) { return (unsigned)(sizeof(cs_path_char)*8); }
API const char *cs_compiler(void) {
#ifdef __clang__
    return __clang_version__;
#else
    return __VERSION__;
#endif
}

API void cs_close(void *opaque) {
    cipher *c=(cipher *)opaque;
    if (!c || c->guard!=GUARD) return;
    if (c->prefix) { if(c->reset)c->reset(c->prefix); c->destroy(c->prefix); }
    if (c->scratch) { if(c->reset)c->reset(c->scratch); c->destroy(c->scratch); }
    if (c->module) cs_unload(c->module);
    SecureZeroMemory(c,sizeof(*c));
    cs_release(c);
}

API int cs_open(const cs_path_char *library,const uint8_t *pads,size_t length,void **out) {
    if (!library || !pads || length!=272 || !out) return -1;
    *out=NULL;
    cipher *c=cs_allocate(sizeof(*c));
    if (!c) return -2;
    c->guard=GUARD;
    c->module=cs_load(library);
    if (!c->module) { cs_close(c); return -3; }
#define RESOLVE(field,type,name) c->field=(type)cs_symbol(c->module,name); if(!c->field){cs_close(c);return -4;}
    RESOLVE(init,init_fn,"keccak_init")
    RESOLVE(destroy,one_fn,"keccak_destroy")
    RESOLVE(reset,one_fn,"keccak_reset")
    RESOLVE(absorb,absorb_fn,"keccak_absorb")
    RESOLVE(squeeze,squeeze_fn,"keccak_squeeze")
    RESOLVE(copy,copy_fn,"keccak_copy")
#undef RESOLVE
    if (c->init(&c->prefix,64,24) || c->init(&c->scratch,64,24) || c->absorb(c->prefix,pads,272)) {
        cs_close(c); return -5;
    }
    c->ready=1;
    *out=c;
    return 0;
}

static int block(cipher *c,const uint8_t *input,uint8_t *output,int decrypt) {
    static const uint8_t descriptor[12]={0,1,0,128,1,0,0,48,0,80,0,64};
    uint8_t left[10]={0},right[10]={0},next[10]={0},message[31]={0},mask[32]={0};
    unsigned nl=6,nr=10;
    int status=0;
    memcpy(left,input,6); memcpy(right,input+6,10); memcpy(message,descriptor,12);
    for (unsigned step=0;step<64;step++) {
        unsigned r=decrypt?63-step:step,ni=decrypt?nl:nr,no=decrypt?nr:nl;
        message[12]=0; message[13]=(uint8_t)r;
        message[14]=0; message[15]=(uint8_t)(ni*8);
        message[16]=0; message[17]=(uint8_t)(no*8);
        memcpy(message+18,decrypt?left:right,ni);
        message[18+ni]=1; message[19+ni]=0; message[20+ni]=2;
        if (c->copy(c->prefix,c->scratch) || c->absorb(c->scratch,message,21+ni) || c->squeeze(c->scratch,mask,32,4)) {
            c->ready=0; status=-6; break;
        }
        if (!decrypt) {
            for(unsigned i=0;i<nl;i++) next[i]=left[i]^mask[i];
            memcpy(left,right,nr); memcpy(right,next,nl);
        } else {
            for(unsigned i=0;i<nr;i++) next[i]=right[i]^mask[i];
            memcpy(right,left,nl); memcpy(left,next,nr);
        }
        unsigned tmp=nl; nl=nr; nr=tmp;
    }
    if (!status) { memcpy(output,left,6); memcpy(output+6,right,10); }
    SecureZeroMemory(left,sizeof(left)); SecureZeroMemory(right,sizeof(right));
    SecureZeroMemory(next,sizeof(next)); SecureZeroMemory(message,sizeof(message));
    SecureZeroMemory(mask,sizeof(mask));
    return status;
}

API int cs_crypt(void *opaque,const uint8_t *input,uint8_t *output,size_t length,int decrypt) {
    cipher *c=(cipher *)opaque;
    if (!c || c->guard!=GUARD || !c->ready || (!input && length) || (!output && length) || length%16 || length>(1u<<26) || (decrypt!=0 && decrypt!=1)) return -1;
    for(size_t i=0;i<length;i+=16) {
        int status=block(c,input+i,output+i,decrypt);
        if(status){SecureZeroMemory(output,length);return status;}
    }
    return 0;
}

static void double_block(const uint8_t in[16],uint8_t out[16]) {
    unsigned carry=in[0]>>7;
    for(unsigned i=0;i<15;i++) out[i]=(uint8_t)((in[i]<<1)|(in[i+1]>>7));
    out[15]=(uint8_t)((in[15]<<1)^(0x87u*carry));
}

API int cs_cmac(void *opaque,const uint8_t *input,size_t length,uint8_t *output) {
    cipher *c=(cipher *)opaque;
    if(!c || c->guard!=GUARD || !c->ready || (!input && length) || !output || length>(1u<<21))return -1;
    uint8_t state[16]={0},work[16]={0};
    int status=0;
    if(!c->subkeys) {
        status=block(c,state,work,0);
        if(status)goto done;
        double_block(work,c->k1); double_block(c->k1,c->k2); c->subkeys=1;
    }
    size_t prefix=length?((length-1)/16)*16:0;
    for(size_t offset=0;offset<prefix;offset+=16) {
        for(unsigned i=0;i<16;i++)work[i]=state[i]^input[offset+i];
        status=block(c,work,state,0); if(status)goto done;
    }
    size_t tail=length-prefix;
    memset(work,0,16);
    if(tail)memcpy(work,input+prefix,tail);
    if(tail!=16)work[tail]=0x80;
    for(unsigned i=0;i<16;i++)work[i]^=state[i]^(tail==16?c->k1[i]:c->k2[i]);
    status=block(c,work,output,0);
done:
    SecureZeroMemory(state,sizeof(state)); SecureZeroMemory(work,sizeof(work));
    if(status)SecureZeroMemory(output,16);
    return status;
}
