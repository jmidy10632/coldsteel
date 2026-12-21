# Third-party licenses and notices

Apache-2.0 applies to original COLDSTEEL material within [LICENSING.md](LICENSING.md). Existing third-party terms remain applicable. No third-party library, compiler, driver, SDK or helper executable is bundled in this source concept.

## Installed software dependencies

The requirements files pin the library versions used by each component. Copies of their installed license records are preserved under [licenses/dependencies](licenses/dependencies/PyCryptodome/LICENSE.rst); the [component inventory](docs/components.json) lists each notice and its digest.

| Component | Role and license records |
| --- | --- |
| PyCryptodome | Installed KMAC256/Keccak dependency; [license](licenses/dependencies/PyCryptodome/LICENSE.rst) |
| cryptography | Installed OpenSSL-backed cryptographic and identity APIs; [license](licenses/dependencies/cryptography/licenses/LICENSE) and accompanying Apache/BSD texts |
| pyOpenSSL | Installed TLS binding; [license](licenses/dependencies/pyOpenSSL/licenses/LICENSE) |
| PyNaCl / libsodium | Installed opaque-file secretstream binding; [PyNaCl license](licenses/dependencies/PyNaCl/licenses/LICENSE) and [libsodium license](licenses/dependencies/PyNaCl/licenses/licenses/LICENSE.libsodium.txt) |
| cffi | Installed foreign-function interface; [license](licenses/dependencies/cffi/licenses/LICENSE) |
| pycparser | Installed C parser dependency; [license](licenses/dependencies/pycparser/licenses/LICENSE) |

Python, OpenSSL, system OpenCL loaders and vendor runtimes have their own terms. Native builds use an external C compiler and the pinned installed PyCryptodome library. Stock Lyrebird/obfs4 is an optional external helper with its own licensing; neither helper binaries nor their transitive libraries are supplied here. Installing dependencies or distributing a compiled derivative requires reviewing that distribution's applicable terms.

## Retained engineering notices

The unchanged texts below came from the broader engineering repository. Their preservation does not mean the corresponding hardware, firmware or toolchain source is included in this software concept.

| Engineering component | Retained record |
| --- | --- |
| Mbed TLS | [Apache-2.0 OR GPL-2.0-or-later text](licenses/9b405ef4c893-LICENSE) |
| verilog-pcie | [MIT text](licenses/ba81481b2d63-COPYING) |
| NXP Plug & Trust | [BSD-3-Clause text](licenses/3960227dc66f-LICENSE.txt) |
| Ibex / OpenTitan | [Apache-2.0 text](licenses/cfc7749b96f6-LICENSE), [Ibex notice](licenses/21b2cb02046e-NOTICE), [OpenTitan notice](licenses/62f0dcbe98a3-NOTICE) |
| PQClean ML-DSA-65 | [Implementation license statement](licenses/5d7798eec4d8-LICENSE) |
| GCC runtime helpers | [GPL-3.0 text](licenses/0b383d5a63da-COPYING3), [Runtime Library Exception](licenses/90077ba306ee-COPYING.RUNTIME) |

The root [NOTICE](NOTICE) reproduces the retained upstream notices. No upstream license or attribution text has been removed or altered. This index identifies scope; it does not replace authoritative terms or claim complete transitive legal clearance.
