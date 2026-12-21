"""Build pinned, unmodified upstream helpers outside the source repository.

Requires a caller-provided Go 1.27.5 toolchain. Go's public checksum database
remains enabled. No Tor daemon, browser, system installation, or bridge is run.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
from zipfile import ZipFile

LYREBIRD = 'gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird'
LYREBIRD_VERSION = 'v0.0.0-20260115133752-0b10edbb61e0'
LYREBIRD_SUM = 'h1:l15DHGpOwsY5auqBcLjmHxUvm7EV3bhRbPVsiu40Hsw='
CONTROL = 'gitlab.com/yawning/obfs4.git'
CONTROL_VERSION = 'v0.0.0-20231012084234-c3e2d44b1033'
GO_VERSION = 'go1.27.5'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go', required=True, help='Trusted Go 1.27.5 executable')
    parser.add_argument('--work-dir', required=True)
    parser.add_argument('--with-compatibility-control', action='store_true')
    args = parser.parse_args()
    go = Path(args.go).resolve(strict=True)
    root = Path(args.work_dir).resolve()
    repository = Path(__file__).resolve().parents[3]
    if root.is_relative_to(repository):
        raise ValueError('Build outputs and module caches must remain outside the source repository')
    root.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.update(GOROOT=str(go.parents[1]), GOPATH=str(root/'gopath'), GOMODCACHE=str(root/'modules'),
        GOCACHE=str(root/'cache'), GOBIN=str(root/'bin'), GOPROXY='https://proxy.golang.org',
        GOSUMDB='sum.golang.org', GONOSUMDB='', GOPRIVATE='', GONOPROXY='', GOTOOLCHAIN='local',
        GOENV='off', GOWORK='off', GOFLAGS='', CGO_ENABLED='0', GOAMD64='v1', GOTELEMETRY='off')
    def run(*arguments, cwd=root):
        done = subprocess.run([str(go), *arguments], cwd=cwd, env=env,
            capture_output=True, text=True, timeout=240,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
        if done.returncode:
            raise RuntimeError('Pinned helper build failed: ' + done.stderr[-4000:])
        return done.stdout
    actual = run('version').strip()
    if not actual.startswith('go version ' + GO_VERSION + ' '):
        raise ValueError('This reproducible build profile requires Go 1.27.5')
    host_os, host_arch = run('env','GOHOSTOS','GOHOSTARCH').split()
    env.update(GOOS=host_os, GOARCH=host_arch)
    suffix = '.exe' if host_os == 'windows' else ''
    (root/'bin').mkdir(exist_ok=True)
    metadata = json.loads(run('mod','download','-json',LYREBIRD+'@'+LYREBIRD_VERSION))
    if metadata['Sum'] != LYREBIRD_SUM or metadata['Version'] != LYREBIRD_VERSION:
        raise RuntimeError('Pinned Lyrebird module checksum mismatch')
    source = root/'source-lyrebird'
    prefix = LYREBIRD + '@' + LYREBIRD_VERSION + '/'
    archive = str(Path(metadata['Zip']).resolve())
    if os.name == 'nt': archive = '\\\\?\\' + archive
    with ZipFile(archive) as package:
        for member in package.infolist():
            if not member.filename.startswith(prefix):
                raise ValueError('Invalid module archive prefix')
            relative = PurePosixPath(member.filename[len(prefix):])
            if relative.is_absolute() or '..' in relative.parts:
                raise ValueError('Invalid module archive path')
            target = source/relative
            if not target.resolve().is_relative_to(source.resolve()):
                raise ValueError('Module path escaped its build directory')
            if member.is_dir(): continue
            data = package.read(member)
            target.parent.mkdir(parents=True,exist_ok=True)
            if target.exists():
                if target.read_bytes() != data:
                    raise ValueError('Existing upstream source was modified; use a fresh work directory')
            else:
                with target.open('xb') as writer: writer.write(data)
    lyrebird = root/'bin'/('lyrebird'+suffix)
    run('build','-mod=readonly','-trimpath','-buildvcs=false','-ldflags',
        '-X main.lyrebirdVersion=0.8.1','-o',str(lyrebird),'./cmd/lyrebird',cwd=source)
    def record(executable, module, version, info, purpose):
        with executable.open('rb') as reader:
            checksum = hashlib.file_digest(reader,'sha256').hexdigest()
        version_info = run('version','-m',str(executable)).splitlines()
        version_info[0] = executable.name + ': ' + GO_VERSION
        return {'binary_filename':executable.name,'binary_sha256':checksum,
            'binary_bytes':executable.stat().st_size,'source_module':module,
            'source_version':version,'module_sum':info['Sum'],'go_mod_sum':info['GoModSum'],
            'origin':info.get('Origin'),'purpose':purpose,
            'go_build_info':version_info}
    helpers = [record(lyrebird,LYREBIRD,LYREBIRD_VERSION,metadata,'Selected production-integration prototype helper; independent deployment review remains required')]
    if args.with_compatibility_control:
        info = json.loads(run('mod','download','-json',CONTROL+'@'+CONTROL_VERSION))
        run('install','-trimpath',CONTROL+'/obfs4proxy@'+CONTROL_VERSION)
        helpers.append(record(root/'bin'/('obfs4proxy'+suffix),CONTROL,CONTROL_VERSION,info,
                              'Older independent compatibility control only; not the selected deployment helper'))
    result = {'go_version':GO_VERSION,'target_os':host_os,'target_arch':host_arch,
        'checksum_database':'sum.golang.org','checksum_database_verification_enabled':True,
        'upstream_lyrebird_source_verified_against_pinned_module_archive':True,
        'upstream_replace_directives_preserved':True,'upstream_code_modified':False,
        'lyrebird_release_tag':'lyrebird-0.8.1','release_tag_signature_verified':False,
        'build_flags':['-mod=readonly','-trimpath','-buildvcs=false','-ldflags=-X main.lyrebirdVersion=0.8.1','CGO_ENABLED=0'],
        'helpers':helpers,'limits':'Source/module consistency and local build provenance; no full dependency audit or independently authenticated release-tag signature.'}
    (root/'helper-provenance.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2))


if __name__ == '__main__':
    main()
