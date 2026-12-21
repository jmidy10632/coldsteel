# COLDSTEEL application architecture

Start with [How COLDSTEEL works](how-coldsteel-works.md) for the block/record distinction, sector sealing and unsealing, and the roles of generation state, key management and delivery. This page maps those concepts to application interfaces and execution paths.

This diagram describes implemented software interfaces and the separate dedicated-hardware prototype. Solid arrows show available software paths. The dashed hardware route is planned application offload, with physical/BSP/host integration still unfinished. Every software backend uses the same fixed 128-bit-block, 256-bit-root-key, 64-round UFN profile; selecting a backend changes execution scheduling, rather than the primitive or authenticated format.

```mermaid
flowchart TB
    app["Application or reference CLI"]
    keyfile["32-byte binary root-key file<br/>UFN CLI input"]
    tlskeys["Authenticated PQ TLS establishment"]
    lifecycle["Key-agile sessions<br/>handles, epochs, credentials and durable replay state"]

    app --> storage["Authenticated file and sector APIs"]
    keyfile --> binding["File / record / sector key domains<br/>header, index, volume, address and generation binding"]
    storage --> binding
    app --> tlskeys
    tlskeys --> lifecycle

    binding --> select["Execution and bounded record scheduling"]
    select -->|python| reference["Python reference SIV / UFN"]
    select -->|native| native["Native CPU<br/>CMAC / S2V and CTR"]
    select -->|native-parallel| parallel["Bounded native worker pool<br/>independent authenticated records / sectors<br/>separate state per job"]
    select -->|gpu| gpu["Hybrid OpenCL GPU path (AMD / Intel)<br/>native CPU CMAC / S2V<br/>GPU counter-block encryption"]
    lifecycle -->|key-agile record API: default Python path| reference

    reference --> results["Encoded records or authenticated plaintext results"]
    native --> results
    parallel --> results
    gpu --> results
    results --> release["Coordinator preserves order<br/>file completion tag and EOF checked on open"]
    release --> files["Staged file output<br/>final destination published on full success"]
    release --> sectors["Sector result / ordered batch list<br/>batch open returns only after every sector verifies"]

    files -->|encrypted objects, optionally| outer["libsodium opaque-file wrapper<br/>separate outer key"]
    outer --> stored["Stored opaque file"]
    outer --> transport["Authenticated padded TLS delivery"]
    files -->|encrypted objects, optionally| transport
    transport --> obfs["Optional stock Lyrebird / obfs4 outer transport"]
    obfs --> network["Network peer"]

    select -.->|planned application offload| pcie["PCIe host / BSP integration<br/>unfinished"]
    pcie -.-> soc["Ibex SoC and masked UFN accelerator<br/>RTL / firmware prototype"]
    services["Signed boot, recovery and rollback policy<br/>NVM / entropy / flash service interfaces"] -.-> soc
    classDef pending fill:#f4f4f4,stroke:#666,stroke-dasharray:5 5;
    class pcie,soc,services pending;
```

The UFN file CLI currently reads a caller-provided binary key file. It does not automatically enroll peers, draw keys from the durable vault or negotiate a network session. The key-agile control-plane API has its own record interface and continues to use the default Python SIV path; file/sector backend options are not automatically propagated into that API.

CMAC remains sequential **within** a record on both native and GPU paths. Parallel native scheduling operates **between** independent records or sectors, and each job closes its native state before completion. GPU parallelism is across the independent CTR counters within an operation. Authentication tags, key domains and the complete UFN round sequence remain unchanged.

For decryption, workers authenticate each record before returning it. The file coordinator can write verified records into its private staged file, but publishes no final destination until all records, completion authentication and EOF have passed. Batch sector opens return one ordered list only after every requested sector authenticates. This API behavior does not implement a multi-sector disk transaction or provide a trusted freshness source; the expected generation still comes from the caller's trusted state.

The privacy adapters take explicitly supplied serialized input files; they are separate CLI/API components and are not automatically applied by `encrypt`. Their pacing and padding do not remove endpoint, size-bucket, lifetime or timing exposure. Plaintext destinations are not automatically sent over the network. The hardware prototype and software backends have separate physical-protection and integration boundaries; no FPGA timing closure, hardware key isolation or FIPS qualification is inferred from this picture.

## Parallel file pipeline

```mermaid
flowchart LR
    source["Input file"] --> coordinator["Coordinator reads bounded records<br/>binds record index / expected length"]
    coordinator --> queue["Bounded submitted / unconsumed window"]
    queue --> a["Native worker A<br/>independent SIV / UFN state"]
    queue --> b["Native worker B<br/>independent SIV / UFN state"]
    queue --> c["Native worker C<br/>independent SIV / UFN state"]
    a --> order["Ordered result consumption"]
    b --> order
    c --> order
    order --> staged["Coordinator writes staged output"]
    staged --> complete["Complete file and EOF checks"]
    complete --> publish["Publish final destination"]
    queue -.->|on failure| drain["Cancel queued jobs<br/>drain running jobs"]
    order -.->|on failure| drain
    staged -.->|on failure| drain
    complete -.->|on failure| drain
    drain --> cleanup["Remove temporary output<br/>preserve existing destination"]
```

The second diagram shows decryption's completion/EOF gate. Encryption similarly preserves ordering and publishes only after input length/EOF checks and completion-record generation succeed. Workers do not receive file handles and never publish output themselves. Running thread jobs cannot be forcibly cancelled; failure cleanup drains them before the operation releases its staged state.

See the [CLI manual](cli-reference.md), parallel execution guide (retained engineering reference), fixed primitive specification (retained engineering reference), [key-agile reference](../reference/keyagile-python/README.md) and hardware baseline (retained engineering reference). These are functional architecture diagrams, without a security-margin, physical-protection or complete-system-proof claim.
