# Privacy profiles v0.1: implementation and review

Current integration note: the file and direct-TLS profiles below retain their version-1 encodings. The optional [Lyrebird/obfs4 outer transport](OBFS4.md) is now implemented and tested separately. Its guide distinguishes the hidden direct ClientHello bytes from remaining endpoint, volume, timing and transport-fingerprint exposure.

I use two independent adapters around already serialized authenticated COLDSTEEL objects. I selected an existing streaming AEAD and an existing authenticated transport, with a small application framing layer for explicit padding and completion. This work adds no block cipher, KEM, signature scheme, or TLS handshake implementation.

## Scope and trust

I assume the design is known. The file observer can inspect opaque bytes and filesystem metadata. The network observer can inspect endpoints, TLS handshakes, lengths, directions, and timing. An authorized peer supplies valid pinned credentials; the host, key files, trust provisioning, and plaintext storage are separate trust boundaries.

My goals are to conceal inner markers and filenames inside the serialized object, group lengths into explicit buckets, and make a bounded pacing policy measurable. These profiles do not supply anonymity, plausible deniability, HTTPS mimicry, indefinite cover traffic, or protection of a compromised authorized endpoint. The optional Lyrebird/obfs4 integration is described in the separate obfs4 guide.

The underlying constructions are implemented by [libsodium secretstream](https://doc.libsodium.org/secret-key_cryptography/secretstream) and native [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html). The application framing and their composition are new experimental integration code and still require review. A maintained component does not validate every use of it.

## Opaque-file profile

Identifier: `COLDSTEEL-OPAQUE-SECRETSTREAM-4096-v1`, configured out of band.

- A fresh native 24-byte secretstream header is the only clear stream header. There is no clear COLDSTEEL magic string or filename.
- Each encrypted message contains exactly 4096 plaintext bytes and has 17 native overhead bytes. The first message holds an encrypted manifest with an internal version marker, original serialized length, and a context digest; unused bytes are random padding.
- For original length `L`, the data-cell count is the next power of two at or above `max(1, ceil(L / 4096))`. Data and padding occupy that many cells. The exact encoded length is `24 + (1 + cell_count) * 4113` bytes.
- Native secretstream authenticates message contents and order. Associated data binds the profile, the caller's public context digest, and each message index. The manifest uses the native message tag; exactly the last data cell uses the native final tag.
- The parser bounds the declared length and requires the exact object size, expected tags, all expected records, and no trailing bytes. It publishes the staged output only after those checks pass.

Native stream initialization and rekeying remain inside libsodium. The binding uses the public PyNaCl API; no nonce schedule or primitive is reimplemented. [PyNaCl's published release record](https://pypi.org/project/PyNaCl/1.6.2/) identifies the pinned package. Wheel provenance is in dependencies (retained engineering reference).

Observed opaque lengths were 8,250 bytes for inputs of 0, 1, 4,095, and 4,096 bytes; 12,363 bytes for 4,097 bytes; and 20,589 bytes for 12,000 bytes. This deliberately adds substantial fixed overhead to tiny inputs. The profile conceals exact length within each bucket and reveals the bucket. File names, paths, timestamps, allocation, prior versions, backup activity, and temporary-file access remain filesystem concerns.

Whole valid objects can still be replayed or replaced with other objects accepted under the same key/context. Use unique object contexts and the inner application's freshness and authorization state. This wrapper is sequential and does not replace authenticated random-access sector storage.

## Padded TLS delivery profile

Identifier: `COLDSTEEL-PADDED-PQTLS13-4096-v1`, configured at the endpoints.

The native OpenSSL engine performs mutual certificate authentication, TLS 1.3, the X25519MLKEM768 hybrid group, and `TLS_CHACHA20_POLY1305_SHA256`. Both endpoints require directly pinned self-signed ML-DSA-65 identities and compare the exact peer certificate. Version, negotiated group, cipher, and absence of ALPN are checked after the handshake; policy mismatch fails closed. Tickets, session caching, and application early-data use are disabled or unused. The exact TLS stack/dependency combination was tested on Windows.

The adapter sends no SNI or ALPN and does not reuse the existing key-agile profile's clear application label. Its native ClientHello, algorithm offers, and hybrid key share remain observable and can identify a particular TLS implementation or configuration. The adapter does not claim to look like browser HTTPS.

Inside TLS, one fixed 4096-byte manifest cell authenticates a version marker, original byte count, bucketed cell count, and public context digest. Exactly that many fixed data cells follow. The native transport authenticates these bytes. Exact framed completion and clean TLS shutdown are required before the received object is published. No file key is transported by the profile.

Pacing enforces a minimum delay between completed application writes. An overrun moves the next write later; it does not trigger a catch-up burst. The default is 10 ms, with a configurable range of 0 to 1 second. Padding and pacing are bounded by the object-size guard and transfer deadline. They do not hide connection start/end or compensate for TCP segmentation, buffering, retransmission, or congestion. There is no traffic-model fitting or ongoing cover traffic.

The native library currently selects the required hybrid group by default; the adapter verifies the result rather than silently accepting another group. A dependency change that negotiates a different group causes failure and requires integration review. This is a tested library profile, not a claim of universal TLS-peer interoperability or a new end-to-end security rating.

## Controlled observations

The 30-group validation record (retained engineering reference) covers native API interoperability, file boundaries, tags and completion, wrong keys/contexts, reordered or damaged records, no-overwrite publication, CLI behavior, peer pins, TLS profile policy, incomplete TCP/TLS streams, timeouts, pacing, and a real inner COLDSTEEL authenticated-file round trip.

The exposure report (retained engineering reference) records six file cases and twelve network cases. Each network size was sent through unshaped TLS, padded TLS without pacing, and padded TLS with a 5 ms interval. A recording TCP relay observed only our generated loopback connections. It parsed visible TLS record headers and ClientHello extensions, retained numeric observations, and discarded the raw bytes.

For the tested native stack, 1,000- and 3,000-byte inputs produced the same padded client-to-server wire length of 18,665 bytes; unshaped TLS produced 11,451 and 13,451 bytes. Padded application writes were 4,096 bytes; their observed TLS record payloads were 4,113 bytes. The complete capture also contains encrypted handshake records and shutdown alerts, so an outer TLS type-23 record is not necessarily application payload.

Neither our payload canary nor the earlier COLDSTEEL ALPN label appeared in these captured bytes. This is a direct fixture check, not evidence that a classifier cannot identify the traffic. The 5 ms policy's observed application-write gaps and actual record-arrival times are recorded separately. Scheduler and TCP batching can make wire arrivals differ from the write schedule.

## Review outcome and remaining work

The measured controls make these two profiles functional for bounded objects on the tested runtime. I will keep their exposure and resource budgets explicit and their failures closed. The README's final note motivates recovery and replacement planning without supplying a claimed protection period.

Production work still includes independent integration review, representative networks and filesystems, held-out traffic captures, deployment-specific privacy criteria, authorized credential lifecycle integration, rate limiting and operational monitoring, wrapping-key custody, protected temporary storage, and a documented object-replay policy. The one-connection listener is a prototype rather than a hardened network service. No detector-resistance certification or cryptanalytic assessment is supplied by this work.
