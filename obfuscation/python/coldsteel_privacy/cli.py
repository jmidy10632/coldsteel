import argparse
import json
import os
from pathlib import Path
import sys

from OpenSSL import SSL, crypto

from .common import PrivacyError, private_output
from .files import open_file, seal_file
from .network import TLSCredentials, receive_one, send_file


def _small_file(path, maximum):
    with Path(path).open('rb') as reader:
        data = reader.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError('Configuration file exceeds its size limit')
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description='Experimental opaque-file and padded TLS privacy adapters')
    commands = parser.add_subparsers(dest='command', required=True)
    keygen = commands.add_parser('keygen', help='Create a separate random 32-byte binary outer key')
    keygen.add_argument('output')
    for name in ('wrap', 'unwrap'):
        command = commands.add_parser(name)
        command.add_argument('--key-file', required=True)
        command.add_argument('--context', default='')
        command.add_argument('source')
        command.add_argument('destination')
    for name in ('send', 'receive', 'obfs4-send', 'obfs4-receive'):
        command = commands.add_parser(name)
        command.add_argument('--cert', required=True)
        command.add_argument('--identity-key', required=True)
        command.add_argument('--peer-cert', required=True)
        command.add_argument('--identity-password-file')
        command.add_argument('--context', default='')
        command.add_argument('--timeout', type=float, default=30)
        if name.startswith('obfs4-'):
            command.add_argument('--helper', required=True)
            command.add_argument('--helper-sha256', required=True)
            command.add_argument('--state-dir', required=True)
        if name != 'obfs4-send':
            command.add_argument('--port', type=int, required=True)
        if name.endswith('send'):
            if name == 'send': command.add_argument('--host', required=True)
            else: command.add_argument('--bridge-file', required=True)
            command.add_argument('--interval', type=float, default=0.01)
            command.add_argument('source')
        else:
            command.add_argument('--bind', default='127.0.0.1')
            if name == 'obfs4-receive':
                command.add_argument('--bridge-output', required=True)
                command.add_argument('--advertise-host')
                command.add_argument('--iat-mode', type=int, choices=(0,1), default=0)
            command.add_argument('destination')
    demo = commands.add_parser('demo')
    demo.add_argument('--work-dir', required=True)
    measure = commands.add_parser('measure')
    measure.add_argument('--work-dir', required=True)
    measure.add_argument('--report', required=True)
    for name in ('obfs4-demo', 'obfs4-measure'):
        command = commands.add_parser(name)
        command.add_argument('--helper', required=True)
        command.add_argument('--helper-sha256', required=True)
        command.add_argument('--work-dir', required=True)
        if name == 'obfs4-measure':
            command.add_argument('--report', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'keygen':
            with private_output(args.output) as writer:
                writer.write(os.urandom(32))
            result = {'created': True, 'key_bytes': 32}
        elif args.command in ('wrap', 'unwrap'):
            operation = seal_file if args.command == 'wrap' else open_file
            result = operation(args.source, args.destination, _small_file(args.key_file, 32),
                               args.context.encode('utf-8'))
        elif args.command == 'demo':
            from .demo import run_demo
            result = run_demo(args.work_dir)
        elif args.command == 'measure':
            from .measure import write_report
            report = write_report(args.work_dir, args.report)
            result = {'report_created': True, 'file_cases': len(report['files']),
                      'network_cases': len(report['network']), 'limitations': report['limitations']}
        elif args.command in ('obfs4-demo', 'obfs4-measure'):
            from .obfs4 import HelperBinary
            from .obfs4_measure import run_demo, write_report
            binary = HelperBinary(Path(args.helper), args.helper_sha256)
            if args.command == 'obfs4-demo':
                result = run_demo(args.work_dir, binary)
            else:
                report = write_report(args.work_dir, args.report, binary)
                result = {'report_created': True, 'network_cases': len(report['network']),
                          'limitations': report['limitations']}
        else:
            password = _small_file(args.identity_password_file, 1024) if args.identity_password_file else None
            credentials = TLSCredentials(Path(args.cert), Path(args.identity_key), Path(args.peer_cert), password)
            options = {'context': args.context.encode('utf-8'), 'timeout_seconds': args.timeout}
            if args.command in ('obfs4-send','obfs4-receive'):
                from .obfs4 import Bridge, HelperBinary, send_obfs4_file, receive_obfs4_one
                binary = HelperBinary(Path(args.helper), args.helper_sha256)
                if args.command == 'obfs4-send':
                    result = send_obfs4_file(args.source, credentials, binary, args.state_dir,
                        Bridge.read(args.bridge_file), interval_seconds=args.interval, **options)
                else:
                    result = receive_obfs4_one(args.destination, credentials, binary, args.state_dir,
                        bind_host=args.bind, bind_port=args.port, advertise_host=args.advertise_host,
                        bridge_output=args.bridge_output, iat_mode=args.iat_mode, **options)
            elif args.command == 'send':
                result = send_file(args.host, args.port, args.source, credentials,
                                   interval_seconds=args.interval, **options)
            else:
                result = receive_one(args.bind, args.port, args.destination, credentials, **options)
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError, TypeError, SSL.Error, crypto.Error):
        # Local CLI only. Do not print paths, key material, or detailed peer errors.
        print('Privacy operation failed; check the configured files, peer policy, limits and context.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
