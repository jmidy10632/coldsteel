# COLDSTEEL privacy adapters v0.2

I built these adapters to conceal the inner object's byte markers, reduce exact-size exposure, and make a bounded network pacing policy functional. They wrap existing serialized objects and leave COLDSTEEL's primitive and authenticated formats intact.

The file profile calls libsodium's secretstream XChaCha20-Poly1305 API through PyNaCl. Network delivery uses the existing native OpenSSL stack through public pyOpenSSL APIs, with TLS 1.3, X25519MLKEM768, mutual ML-DSA-65 certificate pins, and ChaCha20-Poly1305. The optional [Lyrebird/obfs4 adapter](../OBFS4.md) wraps that complete TLS stream using a pinned stock helper executable. Neither profile implements HTTP mimicry.

## Run the controlled demo

From the original workspace root:

```powershell
python -B obfuscation/python/run.py demo --work-dir .\work\coldsteel-privacy-demo
```

The demo generates one-hour test credentials, wraps synthetic bytes, sends them through a real TCP/TLS loopback connection, unwraps them, and checks equality. Credentials and temporary objects are removed when the demo ends. It is not a credential-provisioning service.

For an extracted repository, use Python 3.11+ with [requirements.txt](requirements.txt), then run `python -B obfuscation/python/run.py ...` from the repository root. The tested Windows runtime is Python 3.14.7. [The Windows wheel lock](dependencies/requirements-win-amd64.lock) records hashes; downloaded wheels remain outside the repository. Only the existing UFN integration test additionally needs PyCryptodome from the main reference requirements.

## Opaque files

Create a separate outer key, then wrap an existing authenticated COLDSTEEL file:

```powershell
python -B obfuscation/python/run.py keygen .\work\outer.key
python -B obfuscation/python/run.py wrap --key-file .\work\outer.key --context object-v1 .\work\input.csufn .\work\object.bin
python -B obfuscation/python/run.py unwrap --key-file .\work\outer.key --context object-v1 .\work\object.bin .\work\restored.csufn
```

Supply an existing `input.csufn` produced by the inner reference. The outer key is exactly 32 random binary bytes. A text password is not accepted as a key. Keep this key independent of inner cipher, vault, and identity keys. The profile and public context must be configured identically at both ends; they are not discovered by scanning filenames or guessing algorithms.

Output paths must not exist. Unwrapping stages its output and publishes it only after the complete outer object verifies. The restored inner file still requires its own normal COLDSTEEL verification/decryption. Windows temporary-file privacy depends on the parent directory's ACL; deletion does not promise secure erasure.

## One-shot network delivery

Provision distinct, self-signed ML-DSA-65 client/server certificates with the appropriate client/server EKU and exact out-of-band peer pins. Identity keys may be encrypted PKCS#8; `--identity-password-file` supplies binary password bytes without putting them in the command line. The adapter does not synchronize trust pins with the existing credential vault or manage revocation automatically.

On the receiving side, using your provisioned PEM files:

```powershell
python -B obfuscation/python/run.py receive --bind 127.0.0.1 --port 8443 --cert server.pem --identity-key server.key --peer-cert client.pem --context object-v1 received.bin
```

On the sending side:

```powershell
python -B obfuscation/python/run.py send --host 127.0.0.1 --port 8443 --cert client.pem --identity-key client.key --peer-cert server.pem --context object-v1 --interval 0.01 --timeout 30 object.bin
```

The receiver handles one connection and exits. The default bind address is loopback. Select a non-loopback bind explicitly for a separately authorized deployment. Each direction's native TLS record keys come from the library handshake; the outer file key is never sent by this adapter. Existing key-agile establishment retains its own ALPN and behavior; the new delivery profile sends no ALPN or SNI.

Input bytes are framed into fixed cells, with the number of data cells rounded up to a power of two. `--interval` sets minimum spacing between application writes, in seconds; zero disables pacing for a control run. It does not set TCP packet sizes or impose a hard real-time wire schedule. Endpoints, the TLS handshake, size bucket, connection lifetime, and total volume remain observable.

The source length must be known, and the source must stay immutable during transfer. The prototype has a 1 GiB per-stage input guard. Padding can make an opaque file exceed the network input guard near that boundary, so budget serialized size when composing stages. Each TCP connect and subsequent TLS transfer is timeout-bounded. The default TLS deadline is 30 seconds; a chosen pacing interval must fit the deadline, with time left for I/O and authentication. There is no permanent listener, background cover stream, or automatic reconnect loop.

The receiver requires exact framed completion and authenticated TLS `close_notify` before publication. The send result is not a durable application acknowledgment or an exactly-once delivery contract. Use the existing inner durable-state contract where that property is needed.

## Controlled tests and measurements

Keep work directories outside the repository so generated credentials cannot enter a source snapshot:

```powershell
python -B obfuscation/python/tests/run_tests.py --work-dir ../privacy-test-work --report ../privacy-test-work/validation.json --exposure-report ../privacy-test-work/exposure.json
python -B obfuscation/python/run.py measure --work-dir ../privacy-measure-work --report ../privacy-measure-work/exposure.json
```

The first command runs the 30 functional/profile groups and the exposure cases. The second repeats only the six file and twelve network observations. Report paths are explicit; the `measure` command refuses to overwrite an existing report. Captures use synthetic loopback traffic, and only aggregate observations are written. Raw TLS bytes and ephemeral private credentials are not retained in the reports.

Read the [profile review](../IMPLEMENTATION.md), validation record (retained engineering reference), and exposure observations (retained engineering reference). These records do not establish independent detection resistance, constant-time behavior, cryptanalytic security margins, or production readiness.

## Lyrebird/obfs4

Use `obfs4-send` and `obfs4-receive` for the outer transport, or `obfs4-demo` for the synthetic end-to-end demo. Each requires `--helper` and a separately trusted `--helper-sha256`. Operational state and generated bridge files must remain outside the repository. The [obfs4 guide](../OBFS4.md) supplies setup, ready-file, credential, timing-mode, failure and recovery details.

Build helpers with [tools/build_obfs4_helpers.py](tools/build_obfs4_helpers.py) and a trusted Go 1.27.5 toolchain, or provision an independently verified supported helper. No helper binaries or downloaded Go modules are bundled in the ZIP. The helper provenance (retained engineering reference) records the tested Windows builds and transitive compiled module versions.

To repeat the full obfs4 suite, supply both the selected Lyrebird binary and the older upstream compatibility-control binary:

```powershell
python -B obfuscation/python/tests/run_obfs4_tests.py --helper ../helper-build/bin/lyrebird.exe --helper-sha256 TRUSTED_LYREBIRD_SHA256 --control-helper ../helper-build/bin/obfs4proxy.exe --control-sha256 TRUSTED_CONTROL_SHA256 --work-dir ../obfs4-test-work --report ../obfs4-test-work/validation.json --exposure-report ../obfs4-test-work/exposure.json
```
