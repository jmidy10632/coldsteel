# COLDSTEEL key-agile reference v0.3

Runnable control-plane interpretation of the BATON/FIREFLY-inspired architecture (retained engineering reference). It combines context-bound derivation, directional key handles and epoch lifecycle with the existing COLDSTEEL-UFN data engine. It is not an implementation of historical BATON or FIREFLY internals, and it does not introduce another block primitive.

The core API accepts a 32-byte established secret plus public protocol, session, identity and transcript bindings. The original `demo` remains a shared-fixture example without peer authentication. The optional [authenticated PQ TLS adapter](PQ-ESTABLISHMENT.md) supplies real native TLS 1.3 establishment with X25519MLKEM768, mutually authenticated ML-DSA-65 certificate pins, required ALPN and a context-bound TLS exporter. The new [managed credential and durable-state layer](DURABLE-STATE.md) adds encrypted local vaults, explicit provisioning, staged rotation, persistent epochs/replay counters and acknowledged inbox/outbox recovery. Authentic administrative channels, wrapping-key custody and external rollback anchors remain deployment responsibilities.

## Run

From the repository root, use an activated environment with the pinned requirements. The optional PQ commands additionally need `requirements-pq.txt`:

```powershell
python -B reference/keyagile-python/run.py demo
python -B reference/keyagile-python/tests/run_tests.py
```

For authenticated PQ establishment, use the separate environment and optional dependency pins in `requirements-pq.txt`:

```powershell
python -B reference/keyagile-python/run.py pq-demo
python -B reference/keyagile-python/tests/run_pq_tests.py
```

The exact protocol, trust model, dependency hashes and limits are in [PQ-ESTABLISHMENT.md](PQ-ESTABLISHMENT.md). The existing key-agile data profile remains version 1; the adapter has its own establishment profile identifier.

For managed provisioning and restart recovery, run `run.py durable-demo --work-dir ../coldsteel-work/durable-demo` with the PQ environment, or use the [vault API and acknowledgment contract](DURABLE-STATE.md). This persistent API deliberately requires application acknowledgments; it is not a silent replacement of the original in-memory demo's delivery semantics.

In an extracted repository, use Python 3.11+ with `pycryptodome==3.23.0` and retain sibling `reference/ufn-python/`. Run `python -B reference/keyagile-python/run.py demo` from the repository directory. When checking an immutable package manifest, set `PYTHONDONTWRITEBYTECODE=1` and supply test work/report paths outside that package.

## Implemented behavior

- Session binding includes the exact data-engine profile, external protocol identifier, 32-byte session ID, ordered peer identifiers and 48-byte transcript hash.
- HKDF-SHA-384 derives a 32-byte session root and separate purpose/direction/object/epoch roots. Purpose is restricted to records, files or sectors.
- Opaque local handles authorize a purpose and send/receive direction. They do not export roots through the public API. Python process introspection is outside this API boundary; these are not hardware-protected or non-exportable keys.
- Epochs start at zero and advance by exactly one. Rotation invalidates all prior handles. Revocation prevents handle use, and a domain cannot be reissued in the same epoch. The default 64-domain limit is a resource guard, not a cryptographic usage budget.
- Online records authenticate a 26-byte version/epoch/sequence header. Each handle has a strict in-order counter. Replay, wrong ordering, wrong binding, wrong context and unauthorized handle operations are rejected. Failed verification does not advance the receive counter.
- File and sector adapters delegate to the existing authenticated UFN interfaces using their distinct derived roots. Sectors still require trusted external generation state.

Files and sector records do not serialize the control-plane session, epoch or object context. Their integration must retain an authenticated mapping to the intended handle. This prototype has no persistent object catalog or recovery envelope.

## Exact derivation and record encoding

Let `F(x1,...,xn)` encode each byte string as `BE32(length)||value` and concatenate the results. The domain is ASCII `COLDSTEEL-KEYAGILE-UFN-v1`. All text below is ASCII without an implicit terminator. `B` is `F(domain, UFN_PROFILE, protocol_id, session_id, initiator_id, responder_id, transcript_sha384)`. Identifiers are ordered identically at both peers; local send/receive directions map to the corresponding public wire direction.

```text
salt = SHA384(F(domain, "session-salt", B))
session_root = HKDF-SHA384(established_secret, salt,
                         info=F(domain, "session-root", B), length=32)

info = F(domain, UFN_PROFILE, "object-key", B, BE64(epoch),
         purpose, wire_direction, object_context)
object_root = HKDF-SHA384(session_root, BE64(epoch), info, length=32)
```

Wire directions are ASCII `initiator-to-responder` and `responder-to-initiator`; purposes are ASCII `records`, `files` and `sectors`. External protocol IDs contain 1..128 bytes; peer IDs contain 1..256 distinct bytes each; object contexts contain at most 1,024 bytes. A fresh unique session ID is an integration requirement. Hashing a transcript supplied by an unauthenticated caller does not authenticate that transcript.

A record is `header || UFN-SIV(object_root, context=info).seal(plaintext, aad=(header, *user_aad))`. The big-endian header structure is `>8sHQQ`: magic `CSKA0001`, version 1, epoch and sequence. The user AAD vector has at most 125 components; the underlying engine's aggregate byte limit also includes the header. Plaintext remains limited to 65,536 bytes. Counters advance only after a successful operation and are limited to unsigned 64-bit values. Existing file/sector encodings remain unchanged, with their wrappers deriving separate internal contexts as before.

## Validation and unfinished integration

Functional results (retained engineering reference) cover independent HMAC/SHA-384 HKDF calculation, bidirectional records, authorization, replay/order and failed-open state, context/transcript mismatch, lifecycle, file/sector interoperability, limits and the offline CLI. Tests use public fixtures, not operational secrets.

The original core remains an in-memory reference; its counters reset if the caller recreates it. Use the optional vault-backed managed API for persistent state and credential-generation enforcement. Epoch rotation does not itself update the established secret or implement forward secrecy or secure erasure. Complete database rollback still requires an external freshness anchor. File recovery/migration, recipient envelopes, remote administrative services, OS/HSM wrapping-key custody, durable sector freshness, separate obfuscation and chip implementation remain integration work. No private data should depend on this prototype for production assurance.

## Public controls

- [HKDF, RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html)
- Original architecture and its public BATON/FIREFLY references (retained engineering reference)
- Accelerator integration boundary (retained engineering reference)

The optional adapter selects an explicit native TLS profile; independent primitive/system review remains separate work. This reference neither supplies nor claims a cryptanalytic security margin.

The separate [privacy adapters](../../obfuscation/python/README.md) can wrap serialized authenticated objects for opaque storage and padded TLS delivery. They retain their own keys, peer-pin configuration, framing, and completion rules; they do not change this adapter's ALPN, exporter, or durable acknowledgment contract. Their controlled exposure observations do not validate traffic-classification resistance.
