# How COLDSTEEL works

I use the name COLDSTEEL for an experimental block cipher and the surrounding storage, key-management, transport and accelerator work. This guide explains their roles for systems engineers, developers and other technologists. It describes software runtime **0.9.3.dev1**, the fixed UFN primitive profile **v0.1**, and the separate prototypes identified below. It explains implemented behavior, rather than establishing cryptographic security or production readiness.

## Start with the layers

The [implementation-specification appendix](implementation-specification.md) gives the precise equations, byte encodings and conformance-check command.

The [design rationale](design-rationale.md) explains the construction and system choices behind these interfaces.

A block cipher transforms one fixed-size block under a secret key. A usable storage or communications system also needs authentication, formats, key custody, authorization and recovery. Those jobs belong to different layers here.

| Layer | Its job in COLDSTEEL |
| --- | --- |
| Block primitive | Transform a 16-byte block using the fixed 256-bit-key unbalanced Feistel network (UFN). |
| Authenticated record | Combine that primitive with CMAC/S2V and counter-mode processing to seal a bounded message with a 16-byte tag. |
| File or sector interface | Bind the record to its intended header, position, volume, address or generation, and control when results are returned or published. |
| Key-management control plane | Establish authenticated sessions, derive purpose-specific roots, authorize handles, rotate credentials and maintain supported durable session state. |
| Optional privacy adapters | Wrap serialized encrypted objects for opaque storage or padded TLS delivery, optionally inside obfs4. |
| Execution backend | Run the same software profile using Python, native CPU code or CPU/GPU cooperation. A dedicated RTL/firmware accelerator is a separate prototype. |

The ordinary file CLI accepts a caller-supplied binary key file. It does **not** automatically contact the key-management service, open a vault, negotiate TLS or turn on the privacy adapters. Applications must connect the interfaces they intend to use. The [application architecture](application-architecture.md) shows those connections and the unfinished hardware offload path.

## The block operation: unequal branches, repeated mixing

The fixed profile has a **128-bit block**, a **256-bit input key**, and **64 rounds**. A block is split into a 6-byte left branch and a 10-byte right branch. “Unbalanced” describes those unequal widths; the cipher is still symmetric, meaning that encryption and decryption use the same secret key material.

Key setup uses the input key as the KMAC256 key and a descriptor identifying this exact profile as its message. It produces one 32-byte operative function key. Each round then supplies KMAC256 with:

- The profile descriptor.
- The round number, starting at zero.
- The input and output branch widths.
- The current right-branch bytes.

KMAC256 is the keyed function supplied by the existing library. The implementation requests 32 output bytes, then takes the first 6 or 10 bytes needed for that round. The different labels and encoded fields identify the operation's purpose. The core does **not** store 64 separately generated round keys: it uses one operative key with different round inputs.

One round computes a mask from the right branch, XORs it into the left branch, and swaps their positions:

```text
mask = F(round_number, right_branch, required_left_width)
new_left  = right_branch
new_right = left_branch XOR mask
```

XOR combines equal-length byte strings bit by bit. Swapping makes the widths alternate between 6/10 and 10/6 bytes. After the even total of 64 rounds, their orientation is back to 6/10; concatenating the branches produces a 16-byte ciphertext block.

Decryption walks the rounds backward. The current left branch supplies the same function input used during the corresponding forward round. Recomputing the mask and XORing it removes that round's contribution; the branch positions are restored. It reverses the Feistel operations without attempting to invert KMAC256.

These steps describe reversibility and the implemented profile. The round count and parameter sizes are not, by themselves, a demonstrated security margin. The [executable primitive definition](../reference/ufn-python/coldsteel_ufn/core.py) and implementation source provide the detailed encodings.

## Why sealing is more than block encryption

Raw block encryption has no record tag or knowledge of sector addresses. The storage interfaces therefore use an **authenticated record** operation. Here, “seal” means produce ciphertext together with the information needed to verify the record in its supplied context. The code calls the reverse operation `open`; this guide also calls it **unsealing**.

The record engine derives separate message-authentication (MAC) and counter-mode (CTR) keys from its input root, using different purpose labels and a context. CMAC is the block-cipher authentication calculation; S2V combines the plaintext and associated data into a **synthetic initialization vector**, or SIV. **Associated data** is context that participates in authentication without being encrypted by this record operation. In the sector interface it identifies such things as the volume and logical address.

The 16-byte SIV also serves as the record tag. The CTR side uses a specified transformation of that tag as the starting counter, encrypts successive counter blocks with COLDSTEEL, and XORs the resulting bytes with the plaintext. The encoded inner record is:

```text
16-byte tag || ciphertext
```

Unsealing uses the tag to reconstruct the counter stream and recover candidate plaintext in memory. It then recomputes the tag from that plaintext and the supplied associated data, compares the tags, and returns plaintext only if verification succeeds. **Candidate plaintext exists internally before verification; it is not returned as an authenticated result until verification passes.** CTR processing uses the block cipher's encryption operation in both directions.

This is an experimental CMAC/S2V-plus-CTR adaptation using COLDSTEEL. It is not the standardized AES-SIV suite. The [record engine](../reference/ufn-python/coldsteel_ufn/modes.py) defines the exact tag, padding and counter rules. Expanding one root into multiple purpose-specific keys does not add entropy to that root.

## Sealing a sector

A sector is the logical unit supplied to the storage API, not a disk driver implemented by this repository. The current interface accepts **512-byte or 4,096-byte plaintext sectors**.

The caller supplies:

| Input | Meaning |
| --- | --- |
| 32-byte secret root | Key material obtained from the application's chosen custody mechanism. |
| 16-byte volume ID | Public identity selecting the intended volume context. |
| Logical block address (LBA) | The sector's intended logical location, encoded as an unsigned 64-bit integer. |
| Generation | The application's write-version number for that sector, also unsigned 64-bit. |
| Plaintext | Exactly one supported logical sector. Its length is part of the context. |

`seal_sector` performs the following operations:

1. Validate the inputs and construct the context from the profile descriptor, volume ID, LBA, generation and plaintext size. Integers use the defined big-endian encoding.
2. Derive a 32-byte sector root with KMAC256 under the sector-purpose label and that context.
3. Create the SIV record engine under the `sector/v1` context, deriving its separate MAC and CTR keys.
4. Seal the plaintext while authenticating the sector context as associated data.
5. Prefix the result with the 8-byte generation supplied by the caller.

```mermaid
flowchart TD
    caller["Caller: secret root, volume ID, LBA, generation"] --> context["Encode profile and sector context"]
    size["Plaintext length: 512 or 4096 bytes"] --> context
    context --> derive["KMAC256 derives sector root"]
    derive --> keys["SIV derives separate MAC and CTR keys"]
    context --> auth["CMAC / S2V computes tag"]
    keys --> auth
    plain["Sector plaintext"] --> auth
    auth --> ctr["Tag supplies CTR starting value"]
    keys --> ctr
    plain --> ctr
    ctr --> ciphertext["Sector ciphertext"]
    auth --> record["Generation || tag || ciphertext"]
    ciphertext --> record
    caller -->|generation| record
```

The resulting record is larger than the logical sector:

| Plaintext | Generation | Tag | Encoded record |
| ---: | ---: | ---: | ---: |
| 512 bytes | 8 bytes | 16 bytes | **536 bytes** |
| 4,096 bytes | 8 bytes | 16 bytes | **4,120 bytes** |

The volume ID and LBA are supplied out of band; they are not additional serialized fields in this record. A storage integration must retain their mapping and reserve space for the 24-byte overhead. Mapping, alignment, catalogs and any integrity-tree or recovery metadata add their own costs. This API is not a same-size replacement for a raw disk write.

## Unsealing a sector

`open_sector` takes the secret root, volume ID, LBA, **expected generation** and encoded record. It:

1. Checks that the record has one of the supported encoded lengths.
2. Reads the stored generation and requires it to equal the caller's expected generation.
3. Reconstructs the context and sector root using the supplied volume, LBA, expected generation and size inferred from the record length.
4. Opens the inner SIV record and verifies its tag against that context and the recovered plaintext.
5. Returns the complete plaintext sector on success. Record-format, generation or authentication failure raises `InvalidCiphertext` instead of returning a sector.

For example, sealing 512 bytes at LBA 7, generation 9, produces 536 bytes. Opening those bytes requires the same root and volume ID, LBA 7, and a trusted expectation of generation 9. Different context does not describe the same authenticated record.

### Generation is a caller contract

The generation is a version number, not a secret. The record carries it so that it can be checked, but the record cannot be the authority on which version is current. Authentication of a previously valid record does not establish that it is the latest committed record.

The application must obtain `expected_generation` from trusted state and coordinate writes with its persistence and recovery policy. The sector functions do not allocate generations, increment them, update an integrity tree, advance a protected checkpoint or acknowledge durable disk writes. The wider [storage integration notes](RELEASE-BOUNDARIES.md#sector-freshness) describes proposed services beyond this implemented record interface. The key-agile vault's session replay counters do not automatically fill this sector-freshness role.

### Batches are an API boundary, not a disk transaction

`seal_sectors` and `open_sectors` accept up to 4,096 distinct LBAs per call. They preserve request order. A batch open returns its plaintext list only after every requested sector verifies; it does not return a successful prefix if a later sector fails.

That all-or-failure **return contract** does not atomically commit several sectors to physical storage. The caller still owns physical writes, concurrent updates, generation state and recovery after interrupted persistence.

## A small in-memory example

Run this from `reference/ufn-python/` in an environment with the reference dependencies. The example uses the default Python backend and creates no files:

```python
from secrets import token_bytes
from coldsteel_ufn.storage import seal_sector, open_sector

root = token_bytes(32)
volume_id = token_bytes(16)
payload = b"\x00" * 512

# Generation 9 is fixed demo input, not a freshness service.
record = seal_sector(root, volume_id, 7, 9, payload)
recovered = open_sector(root, volume_id, 7, 9, record)

assert len(record) == 536
assert recovered == payload
```

The root exists only in this process and is not printed or saved. A real integration needs a deliberate way to retain and authorize the key and recover trusted generation state. The [API implementation](../reference/ufn-python/coldsteel_ufn/storage.py) and [CLI manual](cli-reference.md) distinguish the sector Python APIs from the available file/block commands.

## Files use records and a final publication gate

File encryption creates a random public file ID and a 40-byte header containing the format identity, version, suite, record size, file ID and original byte length. Header authentication, each numbered data record and the completion record have separate derivation contexts. The caller supplies the secret root; the file does not contain it.

```text
40-byte public header
16-byte header tag
zero or more tagged data records, in order
16-byte completion tag
end of file
```

The default data-record size is 4 KiB, with 16 KiB and 64 KiB also supported. Record context binds the header, index and expected plaintext length. The completion record binds the record count, and opening also requires the expected end of file.

On decryption, individually verified records may be written to a temporary output file. The requested destination is published only after the complete file verifies, including completion and trailing-data checks. An authentication failure leaves an existing destination untouched, while staged plaintext may already have existed on disk. Directory access controls and the plaintext-storage environment matter.

The optional [transfer journal](transfer-journal.md) tracks attempts and registered staging artifacts for restart and conservative orphan cleanup. A crash around publication can leave an uncertain commit outcome; recovery must inspect that state rather than assume the operation rolled back. The journal is separate from sector-generation authority. Staging and process-crash recovery do not establish physical power-loss durability or secure erasure. Files are transformed into new outputs; these functions do not implement an in-place mutable filesystem.

## The control plane: where keys and authorization come from

The [key-agile prototype](../reference/keyagile-python/README.md) separates key establishment and lifecycle policy from the block primitive. Its optional native TLS adapter authenticates provisioned peers, requires the configured hybrid post-quantum establishment profile, and exports a bound application secret. The exact supported library profile is documented in [PQ establishment](../reference/keyagile-python/PQ-ESTABLISHMENT.md).

HKDF-SHA-384 then derives session and object roots bound to purpose, direction, epoch and object context. An epoch labels a key-management stage of the session; a sector generation labels a sector's write version. They are not interchangeable. Handles authorize uses of the derived roots. File and sector adapters delegate to the existing UFN storage functions with those roots. The integration must retain the correct session/handle/object mapping; the basic file and sector encodings do not serialize all of that control-plane metadata.

The optional [managed vault](../reference/keyagile-python/DURABLE-STATE.md) adds encrypted local credential state, staged rotation, persistent epochs and record replay counters, plus acknowledged inbox/outbox recovery. Its wrapping key comes from external custody. Whole-database rollback protection and exactly-once side effects in another application still require additional integration.

KMAC256 inside the primitive and storage engine, HKDF in the control plane, and the native TLS handshake do different jobs. A successful handshake does not assess the custom cipher. The ordinary root-key file CLI remains usable separately and does not silently acquire these managed services. The key-agile record API currently uses the default Python SIV path; choosing GPU execution for the file CLI does not change that API's execution path.

## CPU, GPU and dedicated hardware

All software backends implement the same fixed profile and authenticated encodings. Native CPU code performs the expensive primitive and authentication work outside Python. Parallel CPU execution schedules independent records or sectors with separate job state and a bounded queue.

The GPU path is hybrid: native CPU code performs CMAC/S2V authentication, while the GPU encrypts independent CTR counter blocks. In `gpu-parallel`, workers keep their own authentication state and one owner services queued GPU requests. CMAC remains sequential within a record; independent records and sectors can be scheduled concurrently. Backend selection changes execution, not the tag format or the required verification step.

A 512-byte payload contains 32 cipher-block lengths, but processing it also involves key setup and authentication; it is not just 32 total block operations. Dispatch and synchronization costs can outweigh GPU throughput on small requests. The performance and qualification notes (retained engineering reference) show why backend selection is workload- and device-specific. Software key-state separation is not isolation from a compromised host, and the host implementations are unmasked.

The separate [hardware overview](HARDWARE-OVERVIEW.md) describes the UFN RTL, masking prototype, Ibex control processor and boot/recovery firmware workstream. Those detailed sources are held outside this concept draft. It is not a completed plug-in PCIe execution backend. Physical interfaces, timing closure and target-specific protection and qualification remain open work; software GPU tests do not complete those hardware obligations.

## Optional outer storage and network delivery

The [privacy adapters](../obfuscation/README.md) operate on explicitly supplied serialized objects. An already sealed COLDSTEEL file can be wrapped with libsodium secretstream under a separate outer key for opaque storage. Delivery can use authenticated, padded TLS with optional stock Lyrebird/obfs4 around that TLS connection. These components are not automatically invoked by the file encryption command, and the sequential opaque-file wrapper is not random-access sector storage.

Padding groups lengths into buckets; pacing controls a bounded write schedule. Endpoints, size buckets, filesystem metadata and traffic timing still expose information. Obfs4 does not make the connection ordinary browser HTTPS. The adapters change the outer representation and delivery, rather than the UFN round function or the inner sector-generation contract.

## What this explanation establishes

This guide describes the operations and return/publication contracts visible in the current implementation. Functional vectors, interoperability checks and recovery tests exercise those contracts. They do not establish a cryptanalytic margin, a complete-system proof, physical side-channel resistance or production approval.

For byte-level details, follow the implementation links above and the [executable primitive definition](../reference/ufn-python/coldsteel_ufn/core.py). For development priorities, use the [release boundaries](RELEASE-BOUNDARIES.md) and review status (retained engineering reference).
