"""Research CLI. Keys are read from files, never supplied as command arguments."""
import argparse
import os
from pathlib import Path
import sys

from .core import COLDSTEELUFN,KEY_SIZE,PROFILE
from .modes import InvalidCiphertext
from .storage import encrypt_file,decrypt_file,CHUNK_SIZES
from .backends import BACKENDS
from .parallel import STORAGE_BACKENDS


def main():
    p = argparse.ArgumentParser(description='Experimental COLDSTEEL-UFN reference; independent review required')
    sub = p.add_subparsers(dest='command',required=True)
    generate = sub.add_parser('keygen')
    generate.add_argument('key_file',type=Path)
    for name in ('encrypt','decrypt'):
        cmd = sub.add_parser(name)
        cmd.add_argument('--key-file',required=True,type=Path)
        cmd.add_argument('--overwrite',action='store_true')
        cmd.add_argument('--backend',choices=STORAGE_BACKENDS,default='python')
        cmd.add_argument('--workers',type=int)
        cmd.add_argument('--max-in-flight',type=int)
        if name == 'encrypt':
            cmd.add_argument('--chunk-size',type=int,choices=CHUNK_SIZES,default=4096)
        cmd.add_argument('input',type=Path)
        cmd.add_argument('output',type=Path)
    for name in ('block-encrypt','block-decrypt'):
        cmd = sub.add_parser(name)
        cmd.add_argument('--key-file',required=True,type=Path)
        cmd.add_argument('--backend',choices=BACKENDS,default='python')
        cmd.add_argument('block_hex')
    args = p.parse_args()
    try:
        if args.command == 'keygen':
            # Mode 0600 applies where honored. Windows ACLs inherit from parent.
            fd = os.open(args.key_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'wb') as target:
                target.write(os.urandom(KEY_SIZE))
            print('Created a 32-byte research key file')
            return 0
        key = args.key_file.read_bytes()
        if len(key) != KEY_SIZE:
            raise ValueError('Key file must contain exactly 32 binary bytes')
        if args.command == 'encrypt':
            encrypt_file(args.input,args.output,key,args.chunk_size,args.overwrite,backend=args.backend,
                         workers=args.workers,max_in_flight=args.max_in_flight)
        elif args.command == 'decrypt':
            decrypt_file(args.input,args.output,key,args.overwrite,backend=args.backend,
                         workers=args.workers,max_in_flight=args.max_in_flight)
        else:
            block = bytes.fromhex(args.block_hex)
            if len(block)!=16:
                raise ValueError('Block must contain exactly 16 bytes')
            if args.backend=='python':
                cipher = COLDSTEELUFN(key)
                result = cipher.encrypt_block(block) if args.command == 'block-encrypt' else cipher.decrypt_block(block)
            elif args.backend=='native':
                from .native import NativeCipher
                with NativeCipher(key) as cipher:
                    result = cipher.encrypt_block(block) if args.command == 'block-encrypt' else cipher.decrypt_block(block)
            else:
                from .opencl import OpenCLGPU
                with OpenCLGPU(key) as cipher:
                    result = cipher.encrypt_blocks(block) if args.command == 'block-encrypt' else cipher.decrypt_blocks(block)
            print(result.hex())
        return 0
    except InvalidCiphertext:
        print('Ciphertext verification failed; output was not published',file=sys.stderr)
        return 2
    except (OSError,ValueError,TypeError,RuntimeError) as error:
        print(str(error),file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
