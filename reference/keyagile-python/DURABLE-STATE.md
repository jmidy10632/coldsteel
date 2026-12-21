# Credential lifecycle and durable state reference v0.1

Key-agile package v0.3 adds an encrypted local vault, administrative credential provisioning/rotation, managed native PQ TLS endpoints and transactional epoch/replay state. The data primitive, existing file/sector encodings and key-agile record encoding remain unchanged. New persistent record APIs add explicit outbox/inbox acknowledgments.

## Trust and storage boundary

`Vault.create(path, wrapping_key)` exclusively creates a SQLite database. `Vault.open` opens an existing database and never creates or resets missing, empty, invalid or unauthenticated state. The caller supplies a uniformly generated 32-byte wrapping key from protected external custody. The vault does not write that key, invent a password fallback or provide an OS/HSM key service. Use a distinct wrapping key for each vault and protect its parent directory with appropriate host access controls.

Identity private keys, peer provisioning records, derived session roots, epochs, handle state, counters and mailboxes are encrypted/authenticated using the established `cryptography` ChaCha20-Poly1305 implementation. Each envelope gets a fresh random 12-byte nonce. Entry AAD binds the vault ID, entry name, schema domain and revision. The authenticated header binds the schema and a random vault ID. Entry size is bounded to 16 MiB; individual record plaintext remains at most 65,536 bytes. SQLite metadata and database structure are not encrypted by this application envelope scheme.

SQLite uses rollback-journal `DELETE`, `synchronous=FULL`, bounded connections and `BEGIN IMMEDIATE`. Critical settings are checked. Each operation uses a separate connection, serializes its read/check/update transaction and closes the connection. Output is returned only after successful commit. SQLite/OS/storage must honor the requested flush semantics. Tests cover process crashes and injected failures; physical power cuts and hardware failure have not been tested.

## Provisioning

The privileged local administrator is the application holding the vault key. Provisioning is a library interface, not a remotely authenticated administration service.

1. Enroll a local identity with `vault.credentials.enroll(identity_uri, role, valid_days=30)`. It generates an ML-DSA-65 private key and self-signed X.509 identity certificate, retaining the private key only inside the encrypted vault and process memory. The validity guard accepts 1..365 days; this is a prototype policy, not regulatory approval.
2. Export the public pin with `export_pin`. Transfer the certificate, identity URI, role and fingerprint through an authentic administrative channel.
3. Call `provision_peer(peer_pin, confirmed_fingerprint)` using an independently confirmed fingerprint. Computing the expected fingerprint from an untrusted download is not independent confirmation. First contact never installs an unchecked peer automatically.
4. Create endpoints with `vault.endpoint(local_id, peer_id)`. The existing native TLS engine authenticates the provisioned identities. Export is tied to the current credential generations, then the derived application root is persisted before the durable session is returned.

The enrollment profile remains exact self-signed certificate pinning, not a general CA or public-PKI service. DNS discovery, authority enrollment, remote administrative authentication and organization-wide distribution are integration work. A caller that has the vault key is a trusted administrator, not an isolated tenant.

## Credential and wrapping-key rotation

`stage_identity_rotation(id, expected_generation)` generates a new local private key/certificate without changing the active credential. Export the pending public pin and deliver it through the authentic administrative channel. The peer calls `stage_peer_rotation(new_pin, confirmed_new_fingerprint, expected_generation, expected_current_fingerprint)`. Duplicate staging, stale generations, changed current pins and mismatched confirmation are refused.

After coordination, each side calls `activate_rotation` for the appropriate local identity or peer record. Activation atomically advances that record's generation and retires its previous pin. Staging can be cancelled. Old cached managed endpoints cannot export, and old managed sessions cannot resume or operate after their local credential references change. Managed operations also recheck credential expiry using host UTC.

Planned activation is blocked by unresolved session inbox/outbox entries and active file/sector handles. Drain record deliveries and migrate any archival storage data before explicitly revoking those storage handles. Epoch rotation and session retirement apply the same storage guard. The API cannot verify an external data migration; revoking a storage handle is the administrator's explicit release decision.

`revoke` immediately blocks the local provisioned credential and its managed sessions, including pending-delivery access. Emergency revocation prioritizes stopping access; recovery of pending or archival data needs a separately authorized policy. Revocation is local to this vault until the update reaches other peers. It does not erase copied credentials, backups or historical ciphertext.

`Vault.rekey(new_key)` re-encrypts all database entries and the header in one SQLite transaction. Securely retain the replacement key before beginning and coordinate the external keystore pointer separately. Old-key instances fail authentication after successful commit; reopening with the new key preserves handles and state. The database transaction does not atomically update an external HSM/OS keystore, destroy old backup copies or prove memory erasure.

## Durable sessions and record processing

`Vault.resume_session(session_id, role)` restores the existing derived application root and state after restart. `list_sessions` returns public recovery identifiers and epoch/retirement metadata. A resumed session rechecks current credential authorization before data operations. The wrapping key and valid managed credentials remain required.

Epochs are per key-agile session. Rotation advances by exactly one and invalidates the previous epoch's handles. A fresh authenticated TLS establishment has a different binding/root and starts a separate session at epoch zero; it is not a global device monotonic counter. Within an epoch, `resume_handle` recovers the same domain and sequence state. Duplicate domain creation cannot reset a counter. Revocation and retirement survive reopening the vault. At most 64 domains per epoch are retained by this reference.

| Operation | Commit and recovery contract |
| --- | --- |
| `seal_record` | Builds and commits one pending ciphertext and advances the send counter before returning it |
| Retrying the same pending plaintext/AAD | Returns the exact existing ciphertext; different data is refused while output is pending |
| `pending_record` | Recovers the pending sequence and exact ciphertext after a crash |
| `acknowledge_sent` | Clears that outbox entry after an authenticated acknowledgment from the receiver/application |
| `open_record` | Verifies the expected epoch/sequence and authentication, then commits the next receive counter and encrypted pending plaintext before returning it |
| Replayed record | Refused using the persisted next sequence, including after restart |
| `pending_plaintext` | Explicitly recovers an accepted but not yet acknowledged application delivery |
| `acknowledge_received` | Clears the inbox entry after durable application processing |

The application must integrate acknowledgments with its real transport and side effects. SQLite state alone cannot supply exactly-once processing in an unrelated database, filesystem or external service. If commit outcome is uncertain, inspect the durable mailbox before retrying or acknowledging. Reading pending plaintext is an explicit recovery operation, not a second acceptance of a replayed network record.

The file/sector adapters use the existing verified-output interfaces while holding the credential/state transaction. They are not a persistent object catalog. Sector-generation freshness still comes from trusted external state. Historical file-key recovery, envelope rewrapping and automatic storage migration remain separate work.

## Whole-database rollback and other limits

Restoring an entire older valid database can also restore its older valid counters and authentication envelopes. No local file, checksum or colocated MAC can establish an independent freshness anchor for that restored state. A TPM-backed monotonic mechanism or trusted external service is required for that additional threat model. This implementation makes no claim to detect full-database rollback, malicious deletion followed by an administrator's explicit reinitialization, compromised host clocks or a compromised process already holding the wrapping key.

On Windows, file access controls inherit from the parent directory; private ACL creation is not implemented. Python private keys, root bytes and temporary serialization can have memory copies; zeroization is not verified. This is reference engineering without independent cryptanalytic, physical, protocol-certification or production approval claims.

## Run and evidence

```powershell
python -B reference/keyagile-python/run.py durable-demo --work-dir .\work\coldsteel-durable-demo
python -B reference/keyagile-python/tests/run_durable_tests.py
```

The demo uses ephemeral administrator-provided wrapping keys, two encrypted fixture vaults, real managed PQ TLS establishment, record mailbox recovery, replay refusal after restart, epoch persistence and staged identity/pin rotation. Fixtures are removed from the checked workspace scratch directory. They are not operational credentials.

Durable validation (retained engineering reference) records 24 functional groups, including subprocess termination before/after commits, restarted state, concurrent writers/readers, output-release failures, tampered entry/revision rejection, native managed TLS, rotation, expiry, revocation, storage guards, wrapping-key replacement and the CLI. Existing 10 UFN, 8 key-agile and 14 PQ TLS groups also remain release checks.

Public implementation references: [SQLite transactions](https://sqlite.org/lang_transaction.html), [SQLite synchronization](https://sqlite.org/pragma.html#pragma_synchronous), [established AEAD API](https://cryptography.io/en/stable/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305).
