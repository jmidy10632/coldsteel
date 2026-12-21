# Release boundaries

This is an experimental concept candidate with one current software baseline. Original functional tests and measurements are bounded engineering evidence. They do not establish a cryptanalytic margin, a complete-system proof, physical protection or production approval.

## Sector freshness

The sector API authenticates its supplied volume, address, generation and size. The caller must know the expected committed generation from trusted state. The API does not implement an integrity tree, protected checkpoint, disk driver or atomic multi-sector commit. Key-agile session replay state does not automatically provide sector freshness.

## Files and recovery

Individually verified records can reach a staged file before whole-file completion. The destination is published only after the required completion and EOF checks. Temporary-file access control and plaintext custody matter. Journal recovery tracks registered artifacts and can report uncertain publication; it must not assume every interrupted commit rolled back. Process-crash checks do not establish physical power-loss durability.

## Keys and transport

Root-key files, vault wrapping keys, peer pins and helper provisioning require deliberate administrative custody. The managed key-agile API and privacy adapters are separate from the ordinary file CLI. Whole-vault rollback, exactly-once external side effects, production service hardening and organizational administration remain integration work.

## Maintenance and separate assets

This release carries one software concept baseline. The [security policy](../SECURITY.md), [contribution guide](../CONTRIBUTING.md) and [release notes](../RELEASE-NOTES.md) describe its status. Detailed hardware and firmware snapshots remain separate engineering assets; see the [hardware overview](HARDWARE-OVERVIEW.md). Licensing, export treatment and operational deployment are separate questions from functional correctness.
