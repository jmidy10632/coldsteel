# Solstice concept — 0.1.0-concept-rc1

Prepared December 21, 2026. This is the first curated concept candidate, with one software baseline rather than the internal repository's historical component milestones.

## Included

- Fixed primitive profile `COLDSTEEL-UFN-128-256-48-80-R64-v1`, with tested runtime `0.9.3.dev1`.
- Python reference, native CPU and OpenCL backends; authenticated records, files and sectors; vectors, source tests and CLI guidance.
- Separate key-management, credential/state and privacy/transport prototypes, with their own dependency and platform requirements.
- Motivation, origins, design rationale, architecture diagram and implementation-specification appendix.

The platform port changes library loading, native build setup and test/report paths. The fixed engine, KMAC usage, native C, OpenCL kernel, authenticated formats and public vectors retain the tested baseline. No cipher parameters have been retuned for this release.

## Recorded validation

82 functional groups passed across the selected Apple/ARM, Windows/AMD, Windows/NVIDIA and Linux/Intel configurations. The implementation appendix passed eight conformance groups and ten reference groups. Fresh extractions of the predecessor source ZIP and optional validation kits also passed native builds and four bounded groups on Apple and Windows/NVIDIA. The candidate's executable source is byte-for-byte identical to that replayed baseline. Documentation and notice changes were checked locally.

The [backend summary](docs/backend-validation.md) distinguishes current functional results, Apple sustained measurements and historical Windows/NVIDIA timing/recovery. Generic platform labels describe coverage; they do not qualify every product from a vendor. Optional device-specific validation kits and raw private reports are separate assets.

## Limits

The algorithm and surrounding system remain experimental. Functional equivalence, authentication-refusal tests and throughput results do not establish cryptographic strength, side-channel protection or production approval.

Apple transfer journaling is not implemented; this port did not validate Apple control-plane, TLS/obfs4 delivery or journal recovery. There is no Metal backend. Windows/ARM and Linux/ARM remain untested. Sector freshness requires trusted external generation state. Process-crash recovery does not establish physical power-loss durability.

Detailed accelerator RTL, firmware milestones and board assets are held outside this concept; only an architectural overview is included. No completed accelerator card, chip, disk driver or FIPS-validated module is supplied.

## Verification and participation

Verify `SHA256SUMS.txt` with `python -B verify_manifest.py` before installing dependencies or generating files in the extraction. SHA-256 detects a change relative to the trusted checksum; it is not a signature or proof of who published the archive. Follow the [platform quick start](docs/platform-quick-start.md), [contribution guide](CONTRIBUTING.md) and [security policy](SECURITY.md).
