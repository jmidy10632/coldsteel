# SPDX-License-Identifier: Apache-2.0
"""Inspect transfer attempts or reap identity-checked abandoned staging."""
import argparse,json
from coldsteel_ufn.journal import RecoveryStore

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=('status','reap'))
    parser.add_argument('--state-dir',required=True)
    parser.add_argument('--output-root',action='append',required=True)
    args=parser.parse_args()
    try:
        with RecoveryStore(args.state_dir,args.output_root) as store:
            result=store.inspect() if args.command=='status' else store.reap()
        print(json.dumps(dict(passed=True,command=args.command,attempts=result),indent=2));return 0
    except (OSError,ValueError,RuntimeError):
        print(json.dumps(dict(passed=False,error='Journal operation refused; check roots, ownership and state.')));return 1

if __name__=='__main__':raise SystemExit(main())
