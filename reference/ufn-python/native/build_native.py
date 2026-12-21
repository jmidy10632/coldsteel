# SPDX-License-Identifier: Apache-2.0
"""Build the supported-platform native adapter with an explicitly selected compiler."""
import argparse,hashlib,json,os,platform,subprocess,sys
from pathlib import Path
from datetime import datetime,timezone

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    here=Path(__file__).resolve().parent
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler',type=Path,required=True)
    parser.add_argument('--output',type=Path,default=here/('bin/coldsteel_native.dll' if os.name=='nt' else 'bin/libcoldsteel_native.dylib' if sys.platform=='darwin' else 'bin/libcoldsteel_native.so'))
    args=parser.parse_args()
    compiler=args.compiler.resolve(strict=True); source=here/'coldsteel_native.c'
    output=args.output.resolve(); report=output.with_suffix('.build.json')
    if output.exists() or report.exists():raise FileExistsError('Build destinations must be new')
    version=subprocess.run([str(compiler),'--version'],capture_output=True,text=True,check=True).stdout
    if os.name=='nt' and 'clang version' not in version:raise ValueError('Windows recipe requires Clang')
    if os.name!='nt' and not sys.platform.startswith('linux') and sys.platform!='darwin':raise ValueError('Unsupported build platform')
    if sys.platform=='darwin' and platform.machine().lower()!='arm64':raise ValueError('Apple build profile requires native ARM Python')
    output.parent.mkdir(parents=True,exist_ok=True)
    options=['-std=c11','-O3','-Wall','-Wextra','-Werror','-fstack-protector-strong']
    if sys.platform=='darwin':
        sdk=Path(subprocess.run(['/usr/bin/xcrun','--sdk','macosx','--show-sdk-path'],capture_output=True,text=True,check=True).stdout.strip()).resolve(strict=True)
        if not (sdk/'usr/include/string.h').is_file():raise ValueError('Selected macOS SDK headers are unavailable')
        options+=['-dynamiclib','-arch','arm64','-fvisibility=hidden','-isysroot',str(sdk)]
    else:
        options+=['-shared']
        options+=['-Wl,--dynamicbase,--nxcompat,--high-entropy-va,--no-insert-timestamp'] if os.name=='nt' else ['-fPIC','-fvisibility=hidden','-Wl,-z,relro,-z,now,-z,noexecstack','-Wl,--build-id=none']
    options+=['-DCS_SOURCE_SHA256="'+sha(source)+'"']
    command=[str(compiler),*options,str(source),'-o',str(output),*(['-ldl'] if sys.platform.startswith('linux') else [])]
    run=subprocess.run(command,capture_output=True,text=True)
    record=dict(recorded_at_utc=datetime.now(timezone.utc).isoformat(),source_sha256=sha(source),
                compiler_sha256=sha(compiler),compiler_version=version,platform=platform.platform(),
                command=command,build_options=options,stdout=run.stdout,stderr=run.stderr,exit_code=run.returncode,
                binary_sha256=sha(output) if output.exists() else None,
                optimization='Single-thread native full-round loop, cached KMAC prefix; library Keccak implementation',
                side_channel_or_optimality_claim=False)
    with report.open('x',encoding='utf-8',newline='\n') as f:json.dump(record,f,indent=2);f.write('\n')
    print(json.dumps(record,indent=2))
    if run.returncode:raise SystemExit(run.returncode)
if __name__=='__main__':main()
