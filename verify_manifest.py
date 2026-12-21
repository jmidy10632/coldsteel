from pathlib import Path
import hashlib
r=Path(__file__).resolve().parent
lines=(r/'SHA256SUMS.txt').read_text(encoding='utf-8').splitlines();items={}
for line in lines:
 h,n=line.split('  ',1)
 assert n not in items and not n.startswith(('/', '\\')) and '..' not in Path(n).parts and ':' not in n
 items[n]=h
assert {p.relative_to(r).as_posix() for p in r.rglob('*') if p.is_file()}==set(items)|{'SHA256SUMS.txt'}
assert all(hashlib.sha256((r/n).read_bytes()).hexdigest()==h for n,h in items.items())
print('Exact concept manifest verified')
