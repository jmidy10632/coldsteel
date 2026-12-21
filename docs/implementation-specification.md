# Implementation-specification appendix

This appendix specifies the implemented fixed UFN data engine and its authenticated record, file and sector encodings in software runtime **0.9.3.dev1**. It records operations and byte representations, not a security proof, attack margin or approved usage budget. The examples are public test fixtures. No parameter or runtime behavior is changed by this document.

(Random algebra or trig or calculus teacher from our pasts: "Make sure you show your work!")

The Python reference is the control for these checks. Native/GPU backends must reproduce its bytes; the appendix check does not rebuild or physically qualify those backends or the separate hardware prototype.

## 1. Notation and boundary

- `|X|` is the length of byte string `X` in **bytes**; indexing starts at zero.
- `X || Y` concatenates byte strings. `X XOR Y` requires equal lengths.
- `BEw(x)` encodes unsigned integer `x` in exactly `w/8` big-endian bytes; `0 <= x < 2^w`.
- `Z(n)` is `n` zero bytes. `head_m(X)` takes the first `m` bytes. `empty` has length zero.
- Quoted labels are exact ASCII bytes, without an implicit terminator. The explicitly written byte `00` is one zero byte, not two ASCII zero characters.
- `KMAC_L(K,M,S)` means KMAC256 with key `K`, message `M`, customization `S`, and an output length of `L` **bytes**. This appendix uses `L=32` for the data-engine derivations and rounds.

KMAC256 is supplied by the pinned PyCryptodome implementation. Its underlying cSHAKE/Keccak definition is the library/standard boundary, not another custom primitive defined here. The reference test oracle independently implements those operations for functional comparison. [NIST SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) defines KMAC; this appendix defines the project's calls to it.

## 2. Fixed block profile and operative key

Source: [core.py](../reference/ufn-python/coldsteel_ufn/core.py).

```text
profile = COLDSTEEL-UFN-128-256-48-80-R64-v1
|K| = 32                         input key bytes
|P| = |C| = 16                   block bytes
rounds = 64
D = BE16(1) || BE16(128) || BE16(256) ||
    BE16(48) || BE16(80) || BE16(64)
  = hex 000100800100003000500040

K_F = KMAC_32(K, D, "COLDSTEEL-UFN-round-keys-v1")
```

There is one operative function key `K_F` per primitive instance. The round number and widths are encoded in each round's message; this is not a recurrence producing 64 separately stored keys.

## 3. Forward and inverse block equations

For round `r` from 0 through 63:

```text
m_r = 6 if r is even, otherwise 10     left-branch bytes before round r
n_r = 16 - m_r                       right-branch bytes before round r

M_r(B) = D || BE16(r) || BE16(8*n_r) || BE16(8*m_r) || B
F_r(B) = head_(m_r)(KMAC_32(K_F, M_r(B),
                           "COLDSTEEL-UFN-round-F-v1"))
```

`|B|` must equal `n_r`. The function requests 32 bytes from KMAC and then truncates that result to `m_r` bytes; requesting a 6-byte or 10-byte KMAC result is a different operation.

Encryption:

```text
A_0 = P[0:6]                    B_0 = P[6:16]
A_(r+1) = B_r
B_(r+1) = A_r XOR F_r(B_r)       for r = 0,...,63
C = A_64 || B_64
```

After 64 swaps the final widths are 6 and 10 bytes. There is no additional final swap or whitening step in this profile.

Decryption starts with `A_64=C[0:6]`, `B_64=C[6:16]`, then:

```text
B_r = A_(r+1)
A_r = B_(r+1) XOR F_r(A_(r+1))   for r = 63,...,0
P = A_0 || B_0
```

This reverses the implemented XOR/swap updates using the same forward `F_r`. It specifies the inverse operation; it does not assess the construction's strength.

## 4. Authenticated-record key domains

Source: [modes.py](../reference/ufn-python/coldsteel_ufn/modes.py), `SIV`.

For a 32-byte record root `R` and context `ctx`:

```text
B_ctx = D || BE32(|ctx|) || ctx
S = "COLDSTEEL-UFN-SIV-keys-v1"
K_M = KMAC_32(R, "MAC" || 00 || B_ctx, S)
K_C = KMAC_32(R, "CTR" || 00 || B_ctx, S)
E_M(X) = UFN_encrypt(K_M, X)
E_C(X) = UFN_encrypt(K_C, X)
```

Each UFN instance performs the operative-key setup in section 2. Derivation labels identify purposes; they do not add entropy to `R`.

## 5. Doubling, padding and CMAC

Source: `double`, `_CMAC` in [modes.py](../reference/ufn-python/coldsteel_ufn/modes.py).

For a 16-byte string `B`, let `u` be its unsigned big-endian integer:

```text
v = (u << 1) AND (2^128 - 1)
if the highest bit of u is 1: v = v XOR 0x87
dbl(B) = BE128(v)

pad16(X) = X || 80 || Z(15-|X|)     for 0 <= |X| < 16
```

Here `80` denotes the single byte of hexadecimal value 0x80. Define:

```text
L = E_M(Z(16))
C1 = dbl(L)
C2 = dbl(C1)
```

If `M` is nonempty and `|M|` is divisible by 16, take `prefix=M[:-16]` and `last=M[-16:] XOR C1`. Otherwise, let `q=floor(|M|/16)`, take `prefix=M[:16*q]`, and set `last=pad16(M[16*q:]) XOR C2`. This second case includes an empty message.

Starting with `X=Z(16)`, process each 16-byte block `B` of `prefix` in order as `X=E_M(X XOR B)`. Then:

```text
CMAC(M) = E_M(X XOR last)
```

The test suite uses AES-CMAC controls to check these mechanics. [RFC 4493](https://www.rfc-editor.org/rfc/rfc4493) specifies AES-CMAC; the UFN adaptation here is a separate experimental construction.

## 6. S2V tag and CTR bytes

For plaintext `P` and ordered associated-data vector `(A_1,...,A_t)`:

```text
V_0 = CMAC(Z(16))
V_i = dbl(V_(i-1)) XOR CMAC(A_i)        for i = 1,...,t

if |P| >= 16:
    U = P[:-16] || (P[-16:] XOR V_t)
else:
    U = dbl(V_t) XOR pad16(P)

T = CMAC(U)
```

`T` is 16 bytes. Make a copy `Qbytes=T`, clear the high bit of byte 8 and byte 12 (`Qbytes[8] &= 0x7f`, `Qbytes[12] &= 0x7f`), and interpret it as big-endian integer `q`.

```text
k = ceil(|P| / 16)
stream = E_C(BE128(q)) || ... || E_C(BE128(q+k-1))
C = P XOR head_(|P|)(stream)
seal(P, A) = T || C
```

For empty `P`, `k=0` and the stream/ciphertext are empty. Counter blocks are encoded as 128-bit integers. The original unmodified tag is stored and compared; bit clearing affects only the counter copy.

Opening uses the supplied tag and the same CTR operation to compute candidate plaintext. It recomputes `T` from that plaintext and the supplied associated data, compares the complete tags with `hmac.compare_digest`, and returns plaintext only on success. It uses `E_C` for both sealing and opening; it does not use the raw block inverse for CTR.

These mechanics have [RFC 5297](https://www.rfc-editor.org/rfc/rfc5297) controls. Replacing AES with this UFN does not make the resulting suite standardized AES-SIV.

## 7. File header, derivation and framing

Source: [storage.py](../reference/ufn-python/coldsteel_ufn/storage.py).

Let `s` be the plaintext byte length, `c` the chosen record size, and `I` a newly generated 16-byte public file ID:

```text
H = "CSUFN001" || BE16(1) || BE16(1) || BE32(c) || I || BE64(s)
|H| = 40
N = ceil(s/c)
w_i = min(c, s-i*c)              for i = 0,...,N-1

R(label,i) = KMAC_32(K_file, D || H || label || BE64(i),
                    "COLDSTEEL-UFN-file-keys-v1")
FileSIV(label,i) = SIV(R(label,i), ctx="file/" || label)
```

The fixed labels and associated-data vectors are:

| Record | Label / derivation index | Plaintext | Ordered associated data |
| --- | --- | --- | --- |
| Header | `header` / 0 | Empty | `(H,)` |
| Data i | `record` / i | Next `w_i` bytes | `(H, BE64(i) || BE32(w_i))` |
| Completion | `complete` / 0 | Empty | `(H, BE64(N))` |

The file is `H || sealed_header || sealed_data_0 || ... || sealed_data_(N-1) || sealed_completion`, followed immediately by EOF. Record indexes and labels are implicit in this framing, not additional serialized fields. The encoded length is:

```text
encoded_file_bytes = s + 72 + 16*N
```

An empty file has no data records and is 72 bytes. The root is caller-supplied and is not serialized. On opening, the header, data records, completion tag and EOF must all pass before the final destination is published. Temporary plaintext, journal state and crash-time publication uncertainty are separate operational concerns.

## 8. Sector derivation and framing

For volume identity `V` of 16 bytes, unsigned 64-bit address `lba`, generation `g`, and plaintext size `s`:

```text
A = D || V || BE64(lba) || BE64(g) || BE32(s)
|A| = 48
R_sector = KMAC_32(K_volume, A, "COLDSTEEL-UFN-sector-key-v1")
sector_record = BE64(g) || SIV(R_sector, ctx="sector/v1").seal(P, (A,))
|sector_record| = s + 24
```

Supported sizes are 512 and 4,096 bytes, producing 536 and 4,120 bytes. The volume identity and LBA are supplied out of band. Opening checks the encoded length and stored generation against the caller's expected generation, reconstructs `A`, then verifies the SIV record. A mismatch yields `InvalidCiphertext` rather than an authenticated sector result.

The caller supplies trusted freshness state. The record does not allocate generations, commit disk writes or prove that its own generation is current. Batch opens preserve request order and return their list after every requested record verifies; this is not an on-disk transaction.

## 9. Implementation guards

These are parser/work limits in the current reference, not approved cryptographic usage budgets.

| Quantity | Accepted value |
| --- | --- |
| Primitive key / block | 32 / 16 bytes |
| SIV context | At most 4,096 bytes |
| Record plaintext | 0 through 65,536 bytes |
| Associated data | At most 126 byte strings and 1,048,576 aggregate bytes |
| File record size | 4,096, 16,384 or 65,536 bytes |
| File plaintext | At most 1,073,741,824 bytes |
| Sector plaintext | 512 or 4,096 bytes |
| LBA and generation | Integers in `[0, 2^64)`; booleans are refused by the sector API |
| Sector batch | At most 4,096 requests with distinct LBAs |

## 10. Check table and public vectors

The following machine-readable table is part of this appendix. The supplied verification helper checks it against source constants, the public vector files and actual encodings. It does not define a new wire version.

<!-- implementation-constants -->
```json
{
  "profile": "COLDSTEEL-UFN-128-256-48-80-R64-v1",
  "descriptor_hex": "000100800100003000500040",
  "block_bytes": 16,
  "key_bytes": 32,
  "rounds": 64,
  "initial_branch_bytes": [6, 10],
  "round_kmac_bytes": 32,
  "schedule_custom": "COLDSTEEL-UFN-round-keys-v1",
  "round_custom": "COLDSTEEL-UFN-round-F-v1",
  "siv_custom": "COLDSTEEL-UFN-SIV-keys-v1",
  "tag_bytes": 16,
  "max_record_bytes": 65536,
  "max_aad_bytes": 1048576,
  "max_aad_components": 126,
  "max_context_bytes": 4096,
  "file_magic": "CSUFN001",
  "file_struct": ">8sHHI16sQ",
  "file_header_bytes": 40,
  "file_version": 1,
  "local_suite": 1,
  "file_custom": "COLDSTEEL-UFN-file-keys-v1",
  "file_chunk_bytes": [4096, 16384, 65536],
  "max_file_bytes": 1073741824,
  "sector_custom": "COLDSTEEL-UFN-sector-key-v1",
  "sector_context": "sector/v1",
  "sector_plaintext_bytes": [512, 4096],
  "sector_overhead_bytes": 24,
  "max_sectors_per_batch": 4096,
  "counting_sector_aad_hex": "000100800100003000500040000102030405060708090a0b0c0d0e0f0000000000000011000000000000001300000200",
  "empty_counting_file_header_hex": "435355464e3030310001000100001000000102030405060708090a0b0c0d0e0f0000000000000000"
}
```

For the counting context above, `V=hex 000102...0f`, `lba=17`, `g=19`, and sector size 512. The empty-file example uses the same 16-byte counting ID and a 4,096-byte chunk choice.

The complete public blocks and selected intermediate states are in [vectors.json](../reference/ufn-python/tests/vectors.json). These three full-block ciphertexts must match:

| Fixture key / plaintext | Ciphertext hex |
| --- | --- |
| 32 zero key bytes / 16 zero plaintext bytes | `2acbeb63bf17e43a4e3a581d2e416e8e` |
| Key bytes 00..1f / plaintext bytes 00..0f | `096fe9641158f2dd9675a55eb43a4116` |
| 32 bytes ff / 16 bytes ff | `c20a729860470b7e236b301a6ead3fc3` |

The [storage vector file](../reference/ufn-python/tests/storage-vectors-v0.2.json) retains a deterministic 4,097-byte file and both sector sizes from an earlier Windows producer. Its producer identifiers remain historical provenance. Current compatibility means matching those actual encoded bytes; it does not change their provenance.

## 11. Reproduce the checks

With the reference dependencies available, run from the repository root using fresh external paths:

```text
python -B docs/verify_implementation_specification.py --work-dir ../coldsteel-spec-check --report ../coldsteel-spec-report.json
```

The helper checks the table, all three full block vectors and their 12 selected intermediate states through the existing independent oracle, CMAC doubling/padding and SIV controls, explicit derivation messages, both sector encodings, deterministic file reproduction and the file-length equation. It also runs the ten existing reference test groups. The report records section-to-source bindings and hashes without operational secrets or machine-specific paths.

This is functional conformance evidence. It is not exhaustive verification of every possible input, a formal proof, a cryptanalytic assessment or production approval.

## 12. Companion profiles and delegated primitives

This appendix freezes the UFN data-engine operations above. The [key-agile profile](../reference/keyagile-python/README.md#exact-derivation-and-record-encoding) specifies its length-prefixed binding, HKDF-SHA-384 roots and online-record header separately. Its HKDF convention is based on [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869); it does not replace the operative-key setup in section 2.

The [PQ establishment](../reference/keyagile-python/PQ-ESTABLISHMENT.md), [durable-state contract](../reference/keyagile-python/DURABLE-STATE.md) and [privacy profiles](../obfuscation/IMPLEMENTATION.md) state their own interfaces, library dependencies and remaining obligations. TLS, signatures, KEMs and secretstream are supplied by those libraries. This appendix does not reproduce their full internal standards, hardware equations or proposed future storage services.
