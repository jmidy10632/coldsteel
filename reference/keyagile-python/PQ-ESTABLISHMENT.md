# Authenticated post-quantum establishment reference v0.1

This adapter uses native TLS 1.3 through pyOpenSSL 26.5.1 and cryptography 51.0.1. The tested wheel contains OpenSSL 4.1.1. It supplies the previously external establishment step to the existing key-agile API. It does not replace the UFN primitive or invent another KEM, signature scheme, handshake or TLS key schedule.

## Fixed prototype policy

| Component | Required behavior |
| --- | --- |
| Protocol | TLS 1.3 only |
| Key establishment | Native `X25519MLKEM768` hybrid group; no application session is exported for a classical-only group |
| Identity key and certificate signature | ML-DSA-65 |
| Trust | Exact peer certificate provisioned out of band, including its authorized URI identity and initiator/responder role |
| Certificate verification | Native mutual TLS verification, validity, purpose, self-signature and exact pin checks |
| Transport cipher suite | `TLS_CHACHA20_POLY1305_SHA256` |
| ALPN | Private application identifier `coldsteel-keyagile-pq/1` |
| Application root | Native TLS exporter, 32 bytes, fixed application label and encoded key-agile binding as context |
| Limits | 64 KiB input fragments, 1 MiB handshake input, bounded driver steps; connected-socket helper also has a deadline |

The only trust store populated by the adapter contains the expected pinned self-signed peer identity certificate. No system-root fallback or always-accept verification callback is installed. Native TLS proves possession of the corresponding identity private key. The configured pin itself must reach each endpoint through an authentic provisioning process. A pin is an authorization decision; it does not discover whom to trust.

The pinned profile supports one self-signed identity certificate per peer, with `BasicConstraints(ca=False)`, digital-signature key usage, the appropriate client/server EKU and a `urn:coldsteel:peer:` URI SAN. It intentionally does not implement public PKI, CA-chain building, automated issuance, rollover, revocation distribution or OCSP. Even a reissued certificate using the same public key needs an explicit pin update.

The optional [managed vault layer](DURABLE-STATE.md) now implements local enrollment, staged pin/identity activation, revocation and per-operation credential-generation checks. `vault.endpoint` couples that authorization to durable application-state export. The raw pinned endpoint remains available for the original reference interface; it does not acquire the vault's lifecycle guarantees automatically. A managed endpoint requires both the vault and its credential lease. Remote administrative authentication, organization-wide distribution and public-PKI/OCSP services remain outside this local implementation.

pyOpenSSL currently exposes the negotiated-group getter without a public group-list setter. The adapter uses the native default offer and checks the actual negotiated group after the native handshake and again before export. A classical TLS handshake can therefore complete internally, but it cannot produce a COLDSTEEL application session. There is no private-FFI configuration or silent classical fallback. Tests reproduce that refusal using the separate standard-library OpenSSL 3.5.7 backend constrained to X25519.

## Binding and exporter

After native handshake completion and policy verification, both endpoints encode the same ordered metadata with the existing BE32-length-prefixed field encoder: profile ID, ALPN, TLS version, group, cipher suite, ordered peer URI identities, ordered certificate SHA-256 fingerprints, client/server randoms, and client/server Finished values.

The key-agile session ID is SHA-256 over a separately labeled encoding of this metadata. Its `transcript_sha384` field holds SHA-384 of that authenticated channel metadata. This is an application commitment incorporating native verified Finished messages, **not a claim to expose OpenSSL's internal raw TLS transcript hash**.

The adapter calls `Connection.export_keying_material` with label `EXPORTER-COLDSTEEL-KeyAgile-root-v1`, output length 32 and the complete encoded key-agile binding as context. That result is supplied directly to `KeyAgileSession`; it is not printed, serialized or returned as a public root. One endpoint can export one application session. The resulting in-memory handles, epochs and record semantics remain those of the existing key-agile profile.

Fresh native TLS objects are created for each establishment. Session-cache use is disabled, tickets are disabled through the public option, and the adapter never imports a resumable session or sends early data. This reference does not provide a resumable-session API.

## Run and integrate

From the original workspace:

```powershell
python -B reference/keyagile-python/run.py pq-demo
python -B reference/keyagile-python/tests/run_pq_tests.py
```

`pq-demo` generates two ephemeral in-memory ML-DSA-65 identities, provisions each other's pins within the test fixture, runs two distinct native TLS engines over memory BIOs, creates key-agile sessions, and checks an authenticated record round trip. It uses a real TLS handshake, not a preassigned shared application secret. This fixture does not solve real-world credential provisioning.

For application integration, load protected caller-provided material with `load_identity` and provision the peer certificate with `load_peer_pin`. `PQTlsEndpoint` exposes `advance`, `drain_ciphertext` and `receive_ciphertext` for a caller's transport, followed by one `export_session`. Use a deadline in the transport driver. Never log the private key, unencrypted private-key PEM or exported secret.

`establish_socket` accepts an already connected TCP socket, identity and pin. It consumes and closes that **dedicated establishment connection**, flushes the outgoing handshake flight before exporting, and applies a bounded deadline. It does not multiplex application data or append raw COLDSTEEL records to a live TLS stream. The application's data transport, framing and lifecycle remain separate. Functional tests validate both actual loopback TCP establishment and memory-BIO transport.

Install the optional pins in `requirements-pq.txt` for normal installation. The original PyCryptodome-only demo remains available without the optional imports. For a hash-enforced offline reinstall on the tested Windows x64 / CPython 3.14 platform:

```powershell
& .\work\coldsteel-pq-venv\Scripts\python.exe -m pip install --no-index --find-links .\work\pq-wheelhouse --require-hashes -r .\outputs\spn128-research\reference/keyagile-python/dependencies/requirements-pq-win-amd64.lock
```

This offline command assumes the original workspace and an existing target virtual environment. For an extracted repository, adjust the interpreter, wheelhouse and lock paths. The wheelhouse is a workspace scratch asset, not part of the source ZIP. Provenance (retained engineering reference) records exact filenames, official PyPI URLs, release metadata and matching SHA-256 values for every downloaded wheel. Other platforms need appropriate wheels; this platform-specific lock is not a universal wheel lock.

## Validation and limits

PQ validation (retained engineering reference) covers 14 functional groups: matching authenticated bindings and derived-record interoperability; export lifecycle; unknown, expired, absent and replaced pins; ALPN; classical identity refusal; classical-group refusal against a separate TLS backend; input limits; fresh connections; actual loopback sockets; encrypted private-key loading; and the CLI demo. Existing UFN and key-agile tests are also rerun in the new environment.

The adapter is a reference integration, not independent protocol certification. Its original raw endpoint feeds the in-memory core; the optional managed vault path now provides credential-generation enforcement and durable state as specified separately. Native key material and temporary PEM conversion occur in process memory without verified zeroization. Hardware protection, external wrapping-key custody/rollback anchors, durable sector freshness, archival recovery, remote administrative services, denial-of-service hardening and deployment-specific networking need separate implementation and review. A successful establishment does not validate COLDSTEEL's cryptanalytic margins, and standardized algorithm names do not establish FIPS module validation or production approval.

## Public references

- [TLS 1.3 and exporters, RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5)
- [OpenSSL hybrid group documentation](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [pyOpenSSL public TLS and exporter API](https://pyopenssl.org/en/stable/api/ssl.html)
- [PyCA cryptography](https://cryptography.io/)
