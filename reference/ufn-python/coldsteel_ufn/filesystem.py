# SPDX-License-Identifier: Apache-2.0
"""Explicit Windows extended paths; POSIX paths retain their normal meaning."""
import os
from pathlib import Path

def io_path(value):
    path=os.fspath(value)
    if os.name!='nt':return Path(path)
    path=os.path.abspath(path)
    if path.startswith('\\\\?\\'):return Path(path)
    if path.startswith('\\\\.\\'):raise ValueError('Device paths are not supported')
    return Path('\\\\?\\UNC\\'+path[2:] if path.startswith('\\\\') else '\\\\?\\'+path)
