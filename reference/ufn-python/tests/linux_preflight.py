# SPDX-License-Identifier: Apache-2.0
"""Report Linux prerequisites; never infer lifecycle support from OS availability."""
from pathlib import Path
from datetime import datetime,timezone
import argparse,ctypes.util,hashlib,importlib.metadata,json,os,platform,shutil,subprocess,sys

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args()
    packages={}
    for name in ('pycryptodome','PyNaCl','cryptography','pyOpenSSL','cffi'):
        try:packages[name]=importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:packages[name]=None
    reference=Path(__file__).resolve().parents[1]
    linux=sys.platform.startswith('linux');tools={name:shutil.which(name) for name in ('cc','clang','gcc','make','pkg-config','clinfo','lyrebird','obfs4proxy')}
    filesystem=None
    if linux and shutil.which('findmnt'):
        result=subprocess.run(['findmnt','-n','-o','FSTYPE','--target',str(Path.home())],capture_output=True,text=True,timeout=10)
        if result.returncode==0:filesystem=result.stdout.strip()
    reasons=[]
    if not linux:reasons.append('Linux execution is required')
    if platform.machine().lower() not in ('amd64','x86_64'):reasons.append('The validated native adapter target is x86-64')
    expected={'pycryptodome':'3.23.0','PyNaCl':'1.6.2','cryptography':'51.0.1','pyOpenSSL':'26.5.1','cffi':'2.1.1'}
    if packages!=expected:reasons.append('Install the pinned platform-specific dependencies')
    if not tools['cc']:reasons.append('A native C compiler is required')
    native_present=(reference/'native/bin/libcoldsteel_native.so').is_file()
    if not native_present:reasons.append('Build the Linux shared adapter in this source snapshot')
    if filesystem!='ext4':reasons.append('The initial journal target requires private roots on local ext4')
    if linux and os.geteuid()==0:reasons.append('Run validation as an ordinary Linux user')
    report=dict(recorded_at_utc=datetime.now(timezone.utc).isoformat(),platform=platform.platform(),python=sys.version,
        is_linux=sys.platform.startswith('linux'),is_wsl='microsoft' in platform.release().lower(),packages=packages,
        tools=tools,home_filesystem=filesystem,native_library_present=native_present,
        opencl_loader=ctypes.util.find_library('OpenCL'),
        linux_journal_backend_present=(reference/'coldsteel_ufn/journal_linux.py').is_file(),
        linux_native_adapter_supported=linux,linux_parent_crash_harness_supported=linux and (reference/'tests/test_linux_port.py').is_file(),
        full_cpu_lifecycle_ready=not reasons,linux_validation_performed=False,
        reasons=reasons,notes=['Readiness is an environment check, not a functional or security validation.',
            'Use explicit private output/state roots, separate platform journals and a checksum-pinned helper for loopback transport tests.',
            'Linux GPU, other filesystems, power loss, hostile same-UID mutation and administrators are outside this validation.'],
        source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('x',encoding='utf-8') as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print(json.dumps(report,indent=2))
    return 0 if report['full_cpu_lifecycle_ready'] else 2
if __name__=='__main__':raise SystemExit(main())
