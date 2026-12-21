# SPDX-License-Identifier: Apache-2.0
"""Explicit platform dispatch for local transfer journals."""
import os,sys
if os.name=='nt':
    from .journal_windows_impl import RecoveryStore,Transfer,PREFIX,MAX_ATTEMPTS,TOKEN,token,name,decode_identity
elif sys.platform.startswith('linux'):
    from .journal_linux import RecoveryStore,Transfer,PREFIX,MAX_ATTEMPTS,TOKEN,token,name
else:
    raise OSError('Transfer journal requires a supported Windows or Linux profile')
