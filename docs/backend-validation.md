# Recorded platform validation

The experimental runtime 0.9.3.dev1 portability candidate passed the following functional suites. The labels describe selected configurations; detailed machine captures remain private. The fixed primitive and storage formats are unchanged, and historical results retain their own source bindings.

| Platform | Architecture | GPU vendor | Functional groups |
| --- | --- | --- | ---: |
| Apple | ARM | Apple | 30 |
| Windows | x86-64 | AMD | 16 |
| Linux | x86-64 | Intel | 16 |
| Windows | x86-64 | NVIDIA | 20 |

The total is 82 functional groups, with source/report digests in [the data summary](backend-validation.json). See the [platform quick start](platform-quick-start.md) for setup and feature limits.

## Apple / ARM validation

The experimental portability baseline completed ten Python reference groups, four matched block/record/file/sector groups, nine native-parallel groups and seven GPU-parallel groups on Apple/ARM. The primitive, native C, OpenCL kernel, public vectors and authenticated formats are unchanged. Port changes cover build settings, library loading, platform selection and test report paths.

The same candidate passed native/GPU regressions on Windows/AMD, Windows/NVIDIA and Linux/Intel. These are selected configurations. Exact card, driver, compiler/SDK and OS details remain in private engineering records; the public labels do not qualify every model or OS release.

## Matched sustained measurements

The table gives median **sealing / opening MiB/s** across three samples on one Apple/ARM configuration. Files were 16 MiB with 64 KiB records. Each sector case contained 4,096 records: 2 MiB for 512-byte sectors and 16 MiB for 4 KiB sectors. Native CPU and parallel GPU each used two workers and queue four; GPU chunk 256. Serial GPU is a separate control with serial CPU authentication. The settings were matched, not tuned for maximum performance.

| Workload | Native CPU | Serial GPU control | Parallel GPU |
| --- | ---: | ---: | ---: |
| 16 MiB file | 0.868 / 0.869 | 0.565 / 0.564 | 0.997 / 0.995 |
| 4096 x 512-byte sectors | 0.534 / 0.543 | 0.159 / 0.159 | 0.079 / 0.082 |
| 4096 x 4096-byte sectors | 0.804 / 0.822 | 0.552 / 0.550 | 0.791 / 0.792 |

Measurements retain complete authenticated API work, including purpose-specific derivation, authentication, counter processing and state lifecycle. File operations include staged output, flush and publication. Session startup/closure, fixture generation and result checking are outside the timed calls. Opens consumed another backend's output and backend order alternated. There was no clock locking or broad host-noise control. These figures compare the paths within this one environment; they are not an ARM-versus-x86 experiment or a vendor-wide ranking.

All nine late-tag rejection checks passed. Queues drained, sessions closed and GPU paths had no CPU fallback. Tests exercised independent keys, wrong-key/context refusal, ordering and preservation of existing destinations after failure. AC power was checked at the start and end; the temporary idle-sleep request was released afterward.

For these recorded workloads, parallel GPU processing improved file throughput modestly. Native CPU was slightly faster for 4 KiB sectors and substantially faster for 512-byte sectors. The Python compatibility default remains unchanged; acceleration is an explicit choice.

## Remaining scope

The Apple transfer journal is not implemented. This port does not validate Apple control-plane, TLS/obfs4 delivery or parent-process journal recovery. No physical power interruption was performed and no Metal backend is included. Windows/ARM and Linux/ARM remain untested. Functional and performance results establish neither cipher strength nor physical protection or production approval.


# Historical Windows/NVIDIA measurements

A Windows/NVIDIA target completed matched sustained authenticated-API measurements and controlled parent-process crash/restart tests. Those measurements used software runtime 0.9.2, with the same fixed primitive and record formats. These results describe one tested configuration and explicit settings; they do not establish cipher strength, physical protection or production readiness.

## Vendor coverage

The shared OpenCL backend has been exercised with AMD and NVIDIA on Windows, and Intel on Linux. Earlier records contain seven GPU regression groups for AMD and Intel. The NVIDIA bounded suite contains four groups, supplemented by the sustained and recovery run below. The common full-round kernel source digest is unchanged across these records.

Apple/ARM functional and sustained results now appear above. Apple journal recovery remains unimplemented. Windows/ARM and Linux/ARM have not been tested. The [platform quick start](platform-quick-start.md) separates recorded coverage from work still in progress.

These labels summarize selected configurations. They do not qualify every device or operating-system release, and the throughput comparison below is matched only within one Windows/NVIDIA test environment. Detailed card, driver and operating-system metadata stays in the private engineering record. This public summary retains the workload, settings, samples and report digests.

## Measured throughput

The Windows/NVIDIA GPU path used OpenCL. Native CPU and parallel-GPU paths each used two workers and a queue limit of four; the GPU chunk limit was 256 blocks. The serial GPU path is a separate control with serial CPU authentication. These settings were matched, not tuned for maximum performance.

Each cell below is median **sealing / opening MiB/s** across three samples. Files were 16 MiB with 64 KiB records. Each sector case contained 4,096 records: 2 MiB total for 512-byte sectors and 16 MiB for 4 KiB sectors.

| Workload | Native CPU | Serial GPU control | Parallel GPU |
| --- | ---: | ---: | ---: |
| 16 MiB file | 0.398 / 0.397 | 0.199 / 0.200 | 0.399 / 0.413 |
| 4096 x 512-byte sectors | 0.189 / 0.192 | 0.066 / 0.071 | 0.198 / 0.182 |
| 4096 x 4096-byte sectors | 0.361 / 0.371 | 0.186 / 0.185 | 0.534 / 0.539 |

Measurements include complete API work: purpose-specific key derivation, authentication, CTR processing and state lifecycle; file calls include staged writes, flush and publication. Fixture generation, result comparison, evidence checkpoints and session startup/closure are outside the timed calls. One small warm-up preceded the workload, backend order alternated, and timed opens consumed another backend's output. Process CPU time is recorded separately and is not GPU time or an energy measurement. No clock locking or broad host-noise control was performed; three samples do not establish a universal performance ranking.

The hybrid GPU path intentionally retains native CPU authentication. These end-to-end measurements do not isolate its bottlenecks, and they should not be extrapolated to dedicated accelerator performance. The native CPU path remains an available choice when GPU offload offers little benefit on the intended workload.

## Recovery and output checks

Eight Windows journal guard groups passed, followed by 14 real parent-process termination cases: seven checkpoints for each native-parallel and gpu-parallel backend. The checkpoints span inner encryption, outer wrapping, TLS reception, obfs4 reception, plaintext staging, and both sides of final publication. These tests used public synthetic inputs, separate key domains and owned loopback connections with the reviewed stock Lyrebird helper.

Live attempts resisted cleanup; only registered orphan staging with matching identities was reclaimed. Unknown files and final destinations were preserved. Cleanup was idempotent, tracked helpers exited, and a fresh whole-object retry authenticated successfully using the alternate public test key. Wrong-key inputs were refused. Uncertain publication was preserved for revalidation. Late completion-tag and final-sector failures also preserved file destinations or prevented partial batch return. GPU paths had no CPU fallback, bounded queues drained, and worker sessions closed.

AC power was checked at the start and end. A temporary idle-sleep request covered the run and was released afterward. There was no reboot, physical power interruption, driver change, cipher-parameter change or runtime optimization. Staged plaintext can exist on disk; this does not establish secure erasure or physical power-loss durability. The key-establishment control plane and protected hardware were outside this run.

Detailed samples and source-bound report digests accompany the optional validation evidence. Device-specific setup and execution tooling remain a separate optional kit. The underlying implementation appendix and its functional vectors are unchanged.
