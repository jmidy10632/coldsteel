# SPDX-License-Identifier: Apache-2.0
"""Internal Linux helper exec launcher; no credentials or protocol changes."""
import ctypes as c
import os,signal,sys

def main():
    if not sys.platform.startswith('linux') or len(sys.argv)<3:raise ValueError('Internal Linux launcher arguments required')
    parent=int(sys.argv[1]);executable=sys.argv[2]
    if not os.path.isabs(executable):raise ValueError('Absolute helper path required')
    libc=c.CDLL(None,use_errno=True);libc.prctl.argtypes=[c.c_int,c.c_ulong,c.c_ulong,c.c_ulong,c.c_ulong];libc.prctl.restype=c.c_int
    if libc.prctl(1,signal.SIGKILL,0,0,0):raise OSError(c.get_errno(),'Cannot set parent-death signal')
    if os.getppid()!=parent:raise SystemExit(125)
    os.execv(executable,[executable,*sys.argv[3:]])
if __name__=='__main__':main()
