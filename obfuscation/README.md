# Optional privacy adapters

These adapters wrap explicitly supplied serialized objects. They do not change the UFN primitive or inner file/sector formats and are not automatically enabled by the file encryption command.

The opaque-file profile uses libsodium secretstream through PyNaCl under a separate outer key. Padded native TLS delivery uses provisioned peer identities; optional stock Lyrebird/obfs4 wraps the complete TLS connection. Required keys, peer pins, helper binaries and runtime state stay outside this checkout.

Start with the [software quick start](python/README.md), [file/TLS profile](IMPLEMENTATION.md) and [obfs4 guide](OBFS4.md). Source tests are included under `python/tests/`; some require a separately reviewed helper and optional dependencies.

Padding reveals size buckets, pacing has bounded scope, and endpoints and timing remain observable. Obfs4 does not provide browser-HTTPS camouflage or anonymity. This concept makes no detector-resistance or production claim.
