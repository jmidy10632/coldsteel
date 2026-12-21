# COLDSTEEL command-line reference

## Name and invocation

This is the man-page equivalent for the shipped application, privacy, demonstration, build and verification entry points. The names `coldsteel`, `coldsteel-ufn`, `coldsteel-keyagile` and `coldsteel-privacy` below identify documentation pages; this release does not install executables with those names. Invoke the actual Python scripts shown here. Sector batches, provisioning services and hardware control also have API interfaces; a matching administrative CLI is not implied.

Commands below are relative to the repository root. Use a configured Python environment. Native CPU execution supports Windows/Linux x86-64 with pinned PyCryptodome 3.23.0. GPU execution has Windows AMD and native Ubuntu Intel evidence and requires a corresponding OpenCL GPU/compiler. The Linux journal requires private local ext4 roots. Privacy and PQ demos need their separately pinned requirements. Create an external work directory for keys, credentials, vaults, bridge state and reports, such as `../coldsteel-work`; do not put those operational files in the source tree.

Every entry point accepts `-h` or `--help`. [Application architecture](application-architecture.md).

## UFN files and raw blocks: coldsteel-ufn(1)

```text
python -B reference/ufn-python/run.py keygen KEY_FILE
python -B reference/ufn-python/run.py encrypt --key-file KEY_FILE [OPTIONS] INPUT OUTPUT
python -B reference/ufn-python/run.py decrypt --key-file KEY_FILE [OPTIONS] INPUT OUTPUT
python -B reference/ufn-python/run.py block-encrypt --key-file KEY_FILE [--backend MODE] BLOCK_HEX
python -B reference/ufn-python/run.py block-decrypt --key-file KEY_FILE [--backend MODE] BLOCK_HEX
```

`keygen` creates a new 32-byte binary key file and refuses an existing destination. Text passwords are not binary keys. `encrypt` and `decrypt` handle the existing authenticated chunked-file format. File output is staged, and a final plaintext destination is published only after every record, completion tag and EOF verifies. Authentication failure prevents destination publication. Crash recovery can report an uncertain publication outcome. Parent-directory ACLs govern temporary plaintext; deletion does not establish secure erasure.

| File option | Meaning and default |
| --- | --- |
| `--key-file PATH` | Required, exactly 32 binary bytes; key bytes are not command arguments. |
| `--backend python` | Compatibility default. |
| `--backend native` | Single-threaded native CPU CMAC/S2V and CTR. |
| `--backend gpu` | Native CPU authentication plus OpenCL GPU CTR; explicit errors do not fall back. |
| `--backend native-parallel` | Bounded native processing across independent records, preserving order. |
| `--backend gpu-parallel` | Worker-local native authentication with one owner-thread GPU CTR service, preserving ordered results. |
| `--workers N` | Both parallel file backends only; integer 1–32. Default is the smaller of eight and the available process CPU count. |
| `--max-in-flight N` | Both parallel file backends only; integer 1–128, default twice the worker count. Counts submitted/unconsumed records. |
| `--chunk-size N` | Encryption only: 4096 (default), 16384 or 65536 bytes. Decryption reads the chunk size from the authenticated header. |
| `--overwrite` | Permit final replacement on success. Without it, an existing or raced destination is refused. |

Worker options require `native-parallel` or `gpu-parallel`; other backends reject them. `INPUT` and `OUTPUT` must identify different files. Files retain the reference's 1 GiB input guard. No automatic backend threshold, passphrase prompt, standard-input stream mode, sector-device driver or implicit privacy wrapping is provided.

Raw block commands accept exactly 32 hexadecimal characters (16 bytes), print the resulting block as hexadecimal, and support only `python`, `native` or `gpu`. They provide no authentication and are intended for primitive interoperability/fixtures; command arguments and output can be retained by the shell.

Examples:

```powershell
python -B reference/ufn-python/run.py keygen ../coldsteel-work/root.key
python -B reference/ufn-python/run.py encrypt --backend native-parallel --workers 8 --max-in-flight 16 --key-file ../coldsteel-work/root.key input.bin ../coldsteel-work/output.cs
python -B reference/ufn-python/run.py decrypt --backend gpu --key-file ../coldsteel-work/root.key ../coldsteel-work/output.cs ../coldsteel-work/restored.bin
```

Exit status: **0** success/help; **1** caught I/O, configuration or execution error; **2** ciphertext verification failure, or an argument-parser usage error. Authentication failure prints a generic failure message and does not publish a final output. Dependency/import failures can exit nonzero before normal command handling.

Parallel sector batches are Python APIs, not new CLI subcommands. Import `seal_sectors` / `open_sectors` from `coldsteel_ufn.storage`, pass distinct `(lba, generation, bytes)` requests and choose `backend='native-parallel'` / `ParallelNative` or `backend='gpu-parallel'` / `ParallelGPU`. At most 4096 sectors are accepted per batch, with 512- or 4096-byte plaintext sectors. Batch open returns a complete ordered list after all sectors verify; it is not a disk transaction or trusted freshness store. Parallel guide (retained engineering reference).


## Key-agile demonstrations: coldsteel-keyagile(1)

```text
python -B reference/keyagile-python/run.py {demo,pq-demo,durable-demo} [--work-dir PATH]
```

| Command | Behavior |
| --- | --- |
| `demo` | In-memory shared-secret key-agility fixture; no authenticated handshake. |
| `pq-demo` | Two native TLS engines with ephemeral ML-DSA identities and the configured authenticated hybrid-PQ policy; a local demonstration. |
| `durable-demo` | Temporary vaults, fixture enrollment, real establishment, restart/replay state and staged credential rotation. Uses `--work-dir`. |

`--work-dir` defaults to `work/coldsteel-durable-demo` below the current directory; explicitly choose an external directory when running from source. It has no effect on the two in-memory demo commands. These demos do not expose an operational `enroll`, `rotate` or daemon command. Real provisioning, custody, authorization, freshness anchors and application lifecycle use the documented APIs. File/sector backend flags are not automatically propagated into this control-plane interface.

```powershell
python -B reference/keyagile-python/run.py demo
python -B reference/keyagile-python/run.py pq-demo
python -B reference/keyagile-python/run.py durable-demo --work-dir ../coldsteel-work/durable-demo
```

Exit status: **0** all checked demo conditions pass/help; **1** a reported failure or missing PQ dependency; **2** argument usage error. Other unhandled Python errors are nonzero. See [key agility](../reference/keyagile-python/README.md), [PQ establishment](../reference/keyagile-python/PQ-ESTABLISHMENT.md) and [durable state](../reference/keyagile-python/DURABLE-STATE.md).

## Opaque files and TLS delivery: coldsteel-privacy(1)

```text
python -B obfuscation/python/run.py COMMAND [OPTIONS]
```

| Command | Required inputs / behavior |
| --- | --- |
| `keygen OUTPUT` | Create a new separate 32-byte binary outer key. |
| `wrap SOURCE DESTINATION` / `unwrap SOURCE DESTINATION` | `--key-file PATH`; optional `--context TEXT` (default empty, UTF-8). Destinations must not exist. |
| `send SOURCE` | TLS credentials, `--host HOST`, `--port PORT`; optional `--interval` and `--timeout`. |
| `receive DESTINATION` | TLS credentials and `--port PORT`; `--bind` defaults to `127.0.0.1`; one connection. |
| `obfs4-send SOURCE` | TLS credentials, verified helper/state options and `--bridge-file PATH`. No `--host`/`--port` arguments. |
| `obfs4-receive DESTINATION` | TLS credentials, verified helper/state options, `--port`, `--bridge-output`; optional `--bind`, `--advertise-host`, `--iat-mode {0,1}` (default 0). |
| `demo` / `measure` | `--work-dir PATH`; `measure` additionally requires a new `--report PATH`. Synthetic local tests. |
| `obfs4-demo` / `obfs4-measure` | `--helper`, `--helper-sha256`, `--work-dir`; measurement additionally needs a new `--report`. |

TLS credentials mean `--cert`, `--identity-key` and `--peer-cert`; provision identities and exact peer pins separately. Optional `--identity-password-file` supplies binary private-key password bytes, capped at 1024 bytes. Obfs4 transfer helper/state options mean `--helper PATH`, `--helper-sha256 TRUSTED_SHA256` and `--state-dir PATH`; supply an independently trusted hash and keep generated state outside the repository. The bridge file chooses the obfs4 endpoint. The wrapper is outside the authenticated TLS stream; it does not replace peer authentication.

`--timeout` defaults to 30 seconds and `--interval` on send commands to 0.01 seconds; zero interval disables application pacing. Pacing is minimum application-write spacing, not a guaranteed wire schedule. File/network inputs retain their existing limits and padding behavior. Endpoints, size buckets, lifetime and timing can remain exposed. The one-shot receiver requires complete framing and authenticated TLS close before publication. A successful send is not a durable application acknowledgement.

```powershell
python -B obfuscation/python/run.py keygen ../coldsteel-work/outer.key
python -B obfuscation/python/run.py wrap --key-file ../coldsteel-work/outer.key --context object-v1 ../coldsteel-work/output.cs ../coldsteel-work/opaque.bin
python -B obfuscation/python/run.py unwrap --key-file ../coldsteel-work/outer.key --context object-v1 ../coldsteel-work/opaque.bin ../coldsteel-work/restored.cs
```

The outer key must be independent of the inner UFN, vault and identity keys. Unwrapping verifies the outer object; the restored inner file still needs normal COLDSTEEL authentication/decryption. TLS, bridge and helper examples need your provisioned files; placeholder paths/hashes are not working credentials. Detailed transfer examples and supervision rules are in the [privacy CLI guide](../obfuscation/python/README.md) and [obfs4 guide](../obfuscation/OBFS4.md).

Exit status: **0** success/help with JSON result; **1** handled privacy/I/O/configuration/TLS error with a generic stderr message; **2** argument usage error. Dependency/import failures are nonzero.

## Native build and developer commands

```text
python -B reference/ufn-python/native/build_native.py --compiler CLANG [--output NEW_DLL_PATH]
```

The native adapter build uses an explicitly selected reviewed compiler: Windows uses LLVM-MinGW Clang, Linux uses the existing C compiler recipe, and Apple/ARM uses Apple Clang with its macOS SDK. Default outputs are `reference/ufn-python/native/bin/coldsteel_native.dll` on Windows and `reference/ufn-python/native/bin/libcoldsteel_native.so` on Linux; Apple uses `reference/ufn-python/native/bin/libcoldsteel_native.dylib`. Each has an adjacent `.build.json`. Both must be new. Verify the source manifest before building in a working extraction; generated binaries are excluded from the source ZIP. Choose a new `--output` for a comparison build. Exit **0** means compilation succeeded; compiler failure returns its status, Python/configuration failures are nonzero, and parser errors use **2**. Apple builds require a native ARM interpreter and an available macOS SDK. This command builds the adapter; it does not validate cryptographic strength.

Reference checks and benchmarks have their own scripts. Supply fresh reports explicitly to preserve earlier evidence:

```powershell
python -B reference/ufn-python/tests/test_parallel.py --report ../coldsteel-work/parallel-validation.json
python -B reference/ufn-python/tests/benchmark_parallel.py --workers 8 --max-in-flight 16 --samples 3 --report ../coldsteel-work/parallel-benchmark.json
```

The captured help index also covers the original UFN/key-agile/privacy validation scripts, the obfs4 helper builder and the pinned engineering-v0.6 tools. Those engineering commands can write projects, build/sign/model firmware or invoke vendor tools; reading `--help` did not execute them. Their locks and results describe the frozen hardware snapshot. Use hardware reproduction instructions (retained engineering reference) for that version; do not interpret old whole-repository locks as new software locks. There is no installed PCIe card-management CLI or completed physical host driver in this release.

## Files, logging and limits

Keep keys, private identity material, vault databases, generated bridge/helper state, temporary plaintext and operational reports out of source archives. Keys and password bytes are read from files, rather than command arguments. Public contexts, filenames, raw-block fixture arguments and normal process metadata can be visible to the local shell/OS. Output and error behavior are component-specific as described above; do not infer one global exit-code contract for every internal developer script.

These are experimental tools. Functional tests, compiler flags, algorithm names and architecture diagrams establish neither cryptanalytic margins nor physical protection, FIPS validation, complete-system proof or production readiness. Original code is Apache-2.0; upstream terms and notices remain in force. [Project license](../LICENSING.md), component inventory (retained engineering reference), [architecture diagram](application-architecture.md).


## OpenCL selection and journal recovery

The default vendor is AMD on Windows, Intel on Linux and the current `any` GPU catalog on Apple. `COLDSTEEL_OPENCL_VENDOR` accepts `amd`, `intel` or `any`; `COLDSTEEL_OPENCL_DEVICE_INDEX` selects an enumerated GPU, and `COLDSTEEL_OPENCL_CHUNK_BLOCKS` sets the bounded raw block chunk size. Explicit GPU selection does not use CPU OpenCL fallback.

The separate `reference/ufn-python/recovery.py --help` documents opt-in journal status and conservative reap operations. State, output roots and generated test reports belong outside this checkout. The ordinary file CLI does not automatically create or manage a recovery service. The transfer journal is supported only by its Windows and Linux profiles; it remains unavailable on Apple.
