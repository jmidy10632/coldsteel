# UFN and authenticated-storage reference

Software runtime **0.9.3.dev1**, fixed profile `COLDSTEEL-UFN-128-256-48-80-R64-v1`. The Python reference, native CPU adapter and OpenCL source implement the same block and authenticated-storage formats. Start with [the concept guide](../../docs/how-coldsteel-works.md).

## Quick start

Use an activated Python environment with the pinned dependency in `reference/ufn-python/requirements.txt`. From the repository root:

```text
python -m pip install -r reference/ufn-python/requirements.txt
python -B reference/ufn-python/run.py --help
```

Prepare a small public test input outside the checkout. Choose unused output names and keep keys outside the checkout:

```text
python -B reference/ufn-python/run.py keygen ../demo-root.key
python -B reference/ufn-python/run.py encrypt --key-file ../demo-root.key ../sample.txt ../sample.coldsteel
python -B reference/ufn-python/run.py decrypt --key-file ../demo-root.key ../sample.coldsteel ../sample-restored.txt
```

`keygen` writes 32 binary bytes. A password or 64-character text string is not that key file. Existing outputs are refused unless the applicable file command explicitly selects overwrite; input/output paths must differ. Protect parent directories and retain the key deliberately.

## Sector API

From `reference/ufn-python/`, or with that directory on the import path:

```python
from secrets import token_bytes
from coldsteel_ufn.storage import seal_sector, open_sector

root = token_bytes(32)
volume = token_bytes(16)
record = seal_sector(root, volume, 7, 9, bytes(512))
assert len(record) == 536
assert open_sector(root, volume, 7, 9, record) == bytes(512)
```

This is an in-memory demonstration. The application supplies trusted generation state and key custody. Supported plaintext sizes are 512 and 4,096 bytes; encoded records add 24 bytes. Batch APIs preserve order and return plaintext only after every requested record verifies. They do not implement a disk transaction or a freshness anchor.

## Execution

Python is the default. Authenticated file operations also support `native`, `native-parallel`, `gpu` and `gpu-parallel`; raw block commands support Python/native/GPU. Parallel workers have separate authentication state and bounded queues. GPU processing keeps native CPU authentication and offloads CTR block encryption. GPU errors do not trigger a CPU retry.

Generated native binaries are excluded. Build with `native/build_native.py --compiler PATH` and an appropriate reviewed compiler before selecting native/GPU paths. The script records source/compiler hashes and its command. The adapter uses the pinned PyCryptodome implementation; GPU execution additionally needs a supported system OpenCL ICD/device. Windows defaults to AMD selection and Linux to Intel; Apple uses the current OpenCL GPU catalog. Explicit environment overrides remain available. Apple native builds use an ARM interpreter, Apple Clang and an explicit SDK sysroot; the native library is a `.dylib`. The Apple transfer journal is not implemented. Check the [CLI guide](../../docs/cli-reference.md) and source help for details.

The host implementations are unmasked and do not replace the separate protected-hardware workstream. Performance depends on the device and workload.

## Tests and limits

Run `tests/run_tests.py --work-dir DIR --report FILE` with fresh paths outside this checkout. The public vectors and independent functional oracle are included. Other source tests cover acceleration, journals and delivery and require their documented optional dependencies, device capabilities or helper executable.

Raw blocks have no authentication. Files publish their destination after complete verification; staged plaintext can already exist on disk. Sector generation authority, physical power-loss durability, protected memory and secure erasure are not supplied by these reference APIs. See review status (retained engineering reference) for the draft's qualification limits.
