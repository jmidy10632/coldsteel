# Platform quick start

Start with a fresh extraction of the current concept ZIP and use public test data. Run these commands from its top-level folder. Keep virtual environments, keys, reports and working files outside that folder. Verify the distributed manifest before building a native adapter in the working extraction.

I keep the platform labels simple here. Detailed machine captures stay in the private engineering record. A result covers the tested configuration; it does not qualify every device or operating-system release from that vendor.

## Current coverage

| Platform | Architecture | Recorded work |
| --- | --- | --- |
| Windows | x86-64 | Python and native CPU; AMD and NVIDIA OpenCL; authenticated storage and controlled process-crash recovery |
| Linux | x86-64 | Python and native CPU; Intel OpenCL; authenticated storage and controlled process-crash recovery |
| Apple | ARM | Python, native CPU and Apple OpenCL functional checks passed; sustained measurements recorded separately; journal recovery pending |

Apple CPU/GPU functional checks have passed; Apple journal recovery remains unimplemented. Linux/ARM and Windows/ARM are untested. The [testing summary](backend-validation.md) gives the recorded scope and limits.

## Windows

Use a Python 3.11-or-later installation and an ordinary PowerShell window. Create a fresh environment outside the extraction:

```powershell
py -3 -m venv ..\coldsteel-venv
$csPython = (Resolve-Path ..\coldsteel-venv\Scripts\python.exe).Path
```

```powershell
& $csPython -B .\verify_manifest.py
& $csPython -m pip install -r .\reference\ufn-python\requirements.txt
& $csPython -B .\reference\ufn-python\run.py --help
```

This uses the environment's executable directly, so no activation script or execution-policy change is needed. The default backend is Python. For native CPU or GPU execution, first build the matching native adapter with a reviewed Windows Clang toolchain. Follow the [UFN quick start](../reference/ufn-python/README.md) and [CLI guide](cli-reference.md).

Run the reference checks with new fixture and report paths:

```powershell
& $csPython -B .\reference\ufn-python\tests\run_tests.py --work-dir ..\coldsteel-check-01 --report ..\coldsteel-check-01.json
```

The JSON report is beside the extracted folder. Preserve failed reports and use fresh paths for another attempt.

## Linux

Use Python 3.11 or later with virtual-environment support. From the extracted concept root:

```sh
python3 -m venv ../coldsteel-venv
cs_python=../coldsteel-venv/bin/python
```

```sh
"$cs_python" -B verify_manifest.py
"$cs_python" -m pip install -r reference/ufn-python/requirements.txt
"$cs_python" -B reference/ufn-python/run.py --help
```

For native execution, use the existing build recipe with a reviewed C compiler. GPU execution also needs a compatible system OpenCL loader, an available GPU compiler and a tested device. The Linux transfer-journal profile has separate filesystem and lifecycle requirements; a working Python CLI does not qualify another filesystem for recovery.

```sh
"$cs_python" -B reference/ufn-python/tests/run_tests.py --work-dir ../coldsteel-check-01 --report ../coldsteel-check-01.json
```

The report is beside the extracted folder. The [UFN quick start](../reference/ufn-python/README.md) covers file and sector operations; the [CLI guide](cli-reference.md) covers backend selection and recovery commands.

## Apple / ARM

Use a native ARM Python 3.11-or-later environment; an interpreter running under Rosetta does not establish native ARM coverage.

Apple's [Command Line Tools](https://developer.apple.com/documentation/xcode/installing-the-command-line-tools/) are sufficient for the native build. Install them from the Mac's own Terminal if needed:

```sh
xcode-select --install
```

The Python-reference environment setup follows the Linux commands above. The separate Apple validation kit adds read-only discovery and reproducible CPU/GPU functional checks, with JSON reports outside the source extraction. Use it to inspect the live GPU catalog before accelerated operations. The native build selects Apple Clang's macOS SDK explicitly and produces `native/bin/libcoldsteel_native.dylib`. Set the compiler path from `xcrun --find clang` when calling `native/build_native.py`. Apple uses the `any` OpenCL filter; select a verified Apple GPU from the live catalog. The Apple transfer journal remains unimplemented; a Linux journal must not be assumed to work on an Apple filesystem.

Apple recommends Metal for new GPU work because OpenCL is deprecated. The validation will check the actual available interfaces. No Metal implementation is included in this baseline.

## Files, sectors and optional services

Use the Python default for an initial synthetic file round trip. The [UFN quick start](../reference/ufn-python/README.md) gives the key-generation, encryption, decryption and sector API examples. Root keys are 32 binary bytes, with custody outside the source extraction. Raw block commands do not authenticate data.

The accelerated file backends are `native`, `native-parallel`, `gpu` and `gpu-parallel`. GPU paths retain native CPU authentication. Explicit accelerator failure is reported rather than retried on the CPU. Select a device from the live catalog; do not copy a device index from another machine or session. Windows defaults to AMD selection, Linux to Intel and Apple to the current GPU catalog; NVIDIA selection uses the documented `any` vendor filter and a verified NVIDIA device index.

Key-management and privacy prototypes have their own pinned dependencies and setup:

- [Key-management quick start](../reference/keyagile-python/README.md)
- [Privacy and delivery quick start](../obfuscation/python/README.md)
- [Stock obfs4 integration](../obfuscation/OBFS4.md)

Provision the required identities and independent keys before using those services. Keep runtime state and operational reports outside distributable source snapshots. Functional results and process-crash tests do not establish cipher strength, physical power-loss durability or production approval.
