# Lyrebird/obfs4 around authenticated TLS

I integrated the stock Lyrebird managed transport outside the existing pinned TLS delivery profile. The outer helper owns the obfs4 handshake, records, padding and optional timing behavior. My parent code supplies process supervision and the documented local SOCKS5 interface. The inner TLS authentication, required hybrid group, cipher, framing and completion rules are unchanged.

```mermaid
flowchart LR
    A[Authenticated inner object] --> B[Optional opaque-file wrapper]
    B --> C[Padded native TLS client]
    C --> D[Local Lyrebird SOCKS5]
    D -->|obfs4 wire| E[Lyrebird server]
    E --> F[Loopback pinned TLS receiver]
    F --> G[Verified object publication]
```

The local hops still carry TLS. An outside observer sees obfs4 endpoints and traffic properties. No Tor daemon, public bridge, relay circuit or third-party application traffic was used in the controlled tests.

## Selected components and build provenance

The selected helper is Lyrebird 0.8.1, source commit `0b10edbb61e0ca6fb70c7d57aeaabf315f1fade1`. I pinned its canonical Go module version and content sum in the [build script](python/tools/build_obfs4_helpers.py). Go 1.27.5, `CGO_ENABLED=0`, the upstream replacement directives, and the original source were retained. The module checksum database remained enabled. The [Go module reference](https://go.dev/ref/mod#authenticating) explains its consistency checks.

The helper provenance record (retained engineering reference) includes source versions, module sums, compiled dependency versions and executable hashes. A second local build reproduced the same Lyrebird executable hash. The older upstream obfs4proxy build is a compatibility control with common protocol ancestry; it is not the selected deployment helper or an independent cryptographic review.

The official Tor distribution hosts did not resolve here, so this delivery uses a source build rather than a verified Tor Expert Bundle binary. The Go SDK archive matched its official published SHA-256, recorded in toolchain provenance (retained engineering reference). A Tor release-tag signature was not verified. These records establish the stated build chain and consistency; they are not a complete dependency/advisory audit or an independent authenticity guarantee.

Helper executables, the SDK, module caches and third-party source trees remain outside the repository ZIP. Upstream licenses apply to those components. Only integration source, the build script, tests and provenance are included.

## Build or select a helper

From the original workspace, the tested helper is available at `work/coldsteel-obfs4-reproducible-build/bin/lyrebird.exe`. For a fresh build, provide a trusted Go 1.27.5 executable:

```powershell
python -B obfuscation/python/tools/build_obfs4_helpers.py --go C:/path/to/go/bin/go.exe --work-dir ../coldsteel-helper-build --with-compatibility-control
```

The script writes binaries and `helper-provenance.json` under that work directory. It preserves upstream source and does not install a browser, daemon or system service. Build outputs must stay outside the repository. Windows x64 is the tested platform; other platforms require their own builds and validation.

Every helper launch requires an explicit trusted SHA-256. The tested Windows Lyrebird binary hash is:

```text
1756c32cf79c98c93d563131e0885ce85e1a17144ef49c05d65845f1e481fbdf
```

Verify a helper against a separately trusted distribution/build record. Replacing the expected hash with the hash of an untrusted executable would remove that protection. A hash mismatch, missing helper or rejected configuration causes failure; this path does not fall back to direct TLS.

## Run a local demo

From the repository directory, using the original workspace's tested helper path as appropriate:

```powershell
python -B obfuscation/python/run.py obfs4-demo --helper C:/path/to/lyrebird.exe --helper-sha256 1756c32cf79c98c93d563131e0885ce85e1a17144ef49c05d65845f1e481fbdf --work-dir ../obfs4-demo-work
```

The demo performs opaque-file wrapping, authenticated TLS through actual obfs4, received-object validation and unwrapping. Its credentials, active bridge configuration, helper state and raw capture buffers are synthetic and temporary. The helper binaries themselves are retained.

## One-shot delivery with provisioned identities

Use the distinct ML-DSA-65 identity keys and exact peer certificates described in the [privacy quick start](python/README.md). Those TLS identities are separate from the native obfs4 server identity. Provision the outer bridge parameters to the authorized client through a trusted channel.

Start the receiver:

```powershell
python -B obfuscation/python/run.py obfs4-receive --helper C:/path/to/lyrebird.exe --helper-sha256 TRUSTED_SHA256 --state-dir ../receiver-state --bind 127.0.0.1 --port 8444 --bridge-output ../server.bridge.json --cert server.pem --identity-key server.key --peer-cert client.pem --context object-v1 --timeout 30 received.bin
```

Then send an existing opaque object:

```powershell
python -B obfuscation/python/run.py obfs4-send --helper C:/path/to/lyrebird.exe --helper-sha256 TRUSTED_SHA256 --state-dir ../sender-state --bridge-file ../server.bridge.json --cert client.pem --identity-key client.key --peer-cert server.pem --context object-v1 --interval 0.005 --timeout 30 object.bin
```

`TRUSTED_SHA256` is a placeholder for the trusted helper digest. For an authorized remote deployment, select the listening IP explicitly. If binding an unspecified address, supply `--advertise-host` with the actual bridge IP. This profile uses IP literals. The decoded TLS forwarding listener always remains on loopback. The receiver handles one authenticated object and then stops its owned helper.

The bridge file contains a server public parameter bundle and endpoint, not the TLS private key or opaque-file key. Its distribution still affects privacy and access to the endpoint. Generated bridge files and native identity state are prohibited inside the source repository. Protect their parent directories with appropriate OS permissions; Windows ACLs are inherited.

The parent uses the [managed-transport environment](https://spec.torproject.org/pt-spec/configuration-environment.html), validates bounded [startup messages](https://spec.torproject.org/pt-spec/ipc.html), and passes native bridge parameters through the documented [SOCKS5 argument convention](https://spec.torproject.org/pt-spec/per-connection-args.html). It advertises only obfs4, requires the SOCKS argument method, and disables unsafe logging. It does not implement another obfs4 wire variant.

## State, failure and recovery

Startup has a deadline, an 8 KiB line bound and a 64 KiB control-output bound. Helper SOCKS listeners must be loopback. Object guards, pacing checks, peer pins, context validation and authenticated TLS completion continue to apply. The phase deadlines are separate; this is not a single hard real-time deadline across process startup, SOCKS negotiation and TLS transfer.

An exclusive `parent.lock` prevents simultaneous use of one state directory. Clean shutdown releases it. After a parent crash, confirm the recorded process is no longer using that directory before manually removing a stale lock. Do not delete or replace `obfs4_state.json` casually: it contains the native server identity, and changing it requires distributing new bridge parameters.

Owned processes receive stdin closure and bounded shutdown/termination handling. TLS completion is verified before received output publication. Helpers can close their wire connections with TCP resets after application completion; the measurement report records this visible behavior. A send result still does not constitute the inner durable system's acknowledged-delivery contract. There is no automatic bridge revocation, credential-vault synchronization, permanent background service or unlimited reconnect loop.

## Looking like another protocol

Obfs4 is a randomizing transport. It does not turn the stream into valid HTTPS or guarantee acceptance on a network that blocks unknown encrypted protocols. For the distinct goal of resembling ordinary web traffic, [WebTunnel](https://blog.torproject.org/introducing-webtunnel-evading-censorship-by-hiding-in-plain-sight/) is an established candidate for a separate integration with actual HTTPS service behavior.

These controlled results establish that the selected components interoperate; they do not justify a new cryptographic handshake or prove a novel camouflage design necessary. I would first define the intended network's privacy criteria and evaluate an established protocol adapter. Any later framing experiment needs a separate identifier, bounded resource policy and independent review while retaining authenticated TLS. A recognizable prefix alone would not implement that protocol's behavior.

The README's final note informs this work through explicit budgets, replaceable components, protected state and honest recovery limits. No permanent protection, anonymity or nation-state resistance is claimed.
