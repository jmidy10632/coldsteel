# Transfer journaling and parent-process recovery

Runtime v0.9.0 provides opt-in Windows and Linux lifecycle layers around the existing authenticated APIs. The cipher, key derivation, authenticated formats, CPU/GPU scheduling and third-party libraries remain unchanged. Current evidence (retained engineering reference), operator CLI (retained engineering reference).

The Windows details below retain their NTFS scope. The separate Linux implementation (retained engineering reference) uses private mode0700 ext4 roots, descriptor-relative operations, flock leases and quarantine; Windows/Linux databases are not interchangeable. Linux build and tests (retained engineering reference).

`RecoveryStore` uses SQLite WAL with `synchronous=FULL` for operational state. Each attempt holds a non-shared Windows lease handle. A cleaner must acquire that lease before acting, so it does not infer ownership from a PID or elapsed time. Explicit output roots are checked against their recorded directory identities. The implementation requires a fixed local NTFS volume and rejects reparse ancestors. Ancestor handles request FILE_LIST_DIRECTORY as well as attributes, and remain open without delete sharing while the store is in use. Attributes-only handles did not prevent directory rename in the physical test; runtime v0.8.1 corrects that gap. Extended paths and physical test scope (retained engineering reference).

Before writing, an artifact receives a generated name and a durable planned record. Its native file identity is then bound to the record before any payload is written. Output is flushed, the journal records `publish-pending`, and publication renames the still-open file handle. Existing authentication and completion checks finish before their output context can publish. Publication retains the caller's original overwrite policy; outer privacy operations remain no-overwrite.

Cleanup opens only a journal-registered staging name under an explicitly approved output root. It rejects unexpected names, root changes, reparse objects, multiple links, busy handles and file-identity mismatches. Matching objects are unlinked by their opened handle. Unknown files, final destinations and legacy temporary files are never scanned for deletion. A crash before identity binding can leave an empty unidentified candidate; it is retained rather than claiming ownership. A malformed journal or protected object causes refusal, not a broader cleanup search.

```mermaid
flowchart LR
    A[Attempt holds OS lease] --> B[Plan generated staging name]
    B --> C[Bind file identity before payload]
    C --> D[Write and verify through existing API]
    D --> E[Flush and record publish pending]
    E --> F[Rename opened handle]
    F --> G[Record published]
    H[Parent terminated] --> I[Restart acquires abandoned lease]
    I --> J{Registered staging identity matches?}
    J -->|Yes| K[Unlink that opened staging object]
    J -->|No or unknown| L[Retain and report]
    I --> M[Preserve all published destinations]
    M --> N[Authenticate again or retry whole object]
```

If the process dies after rename but before the journal records publication, cleanup preserves the destination and reports `publication-uncertain`. It never promotes a partial file or trusts a journal state as proof of authentication. The application must revalidate any completed object with the proper keys and context or retry from its original input to an appropriate destination.

## API and operator use

The journal is explicit. Existing unjournaled calls retain their behavior. State and outputs must be outside the source repository, and every destination's direct parent must appear in `output_roots` (maximum 16). Every attempt uses a new internal ID; an application can supply the same public 32-hex transfer ID to relate retries. No encryption keys, plaintext, credentials or automatic retry recipe are stored in the database; it does contain private operational metadata such as names, roots and attempt states.

```python
from pathlib import Path
from coldsteel_ufn import ParallelGPU
from coldsteel_ufn.journal import RecoveryStore
from coldsteel_ufn.storage import encrypt_file, decrypt_file

out = Path(r"C:\private-work\outputs")  # Existing, application-controlled directory.
with RecoveryStore(r"C:\private-work\journal", [out]) as store:
    cleanup_report = store.reap()  # Inspect blocked/uncertain outcomes before retrying.
    with store.attempt(public_transfer_id) as attempt:
        with ParallelGPU(workers=16, max_in_flight=32) as engine:
            encrypt_file(source, out / "inner.cs", root_key, chunk_size=65536,
                         backend=engine, journal=attempt)
            decrypt_file(out / "inner.cs", out / "restored.bin", root_key,
                         backend=engine, journal=attempt)
```

Opaque `seal_file` / `open_file` and TLS `receive_connected` / `receive_one` accept the same `journal=attempt` keyword. Journaled `send_obfs4_file` / `receive_obfs4_one` take `state_dir=attempt.helper_state('client' or 'server')` and `journal=attempt`. This opt-in path requires the complete repository's Windows reference implementation; ordinary privacy adapters do not import it.

```powershell
python -B reference/ufn-python/recovery.py status --state-dir C:\private-work\journal --output-root C:\private-work\outputs
python -B reference/ufn-python/recovery.py reap --state-dir C:\private-work\journal --output-root C:\private-work\outputs
```

These commands inspect or clean state. They do not encrypt data, supply keys, resume bytes, or automatically start a network connection. The regular encryption CLI is unchanged; journal integration is an explicit application API.

## Helper and trust boundaries

Journaled helpers use isolated per-attempt state and a Windows job with kill-on-close behavior. The job is assigned using the exact retained child-process handle, not a PID lookup. Parent-crash tests verify helper exit. Existing stdin-close supervision remains enabled. The short process-creation/assignment handoff is not a proof of all possible crash instruction boundaries; untracked helper state is not treated as an owned staging file.

New attempts create new helper state and obtain fresh bridge routing information. TLS identities and peer pins remain caller supplied and unchanged; authentication is required again. Stable provisioned bridge-identity migration is outside this prototype. Helper state may contain private material and is retained in its attempt directory rather than recursively deleted. A separate application retention policy is needed for old metadata and helper state.

The state directory and output roots must be access-controlled by the application. This journal is not an encrypted vault, an authenticated audit log, or protection against an administrator or malicious code running with the same authority. Staging can contain plaintext. Unlinking is not physical erasure, and Windows ACL inheritance still matters. Logical CPU/GPU key separation and the existing unmasked host profile are unchanged.

These tests cover process termination and restart on local Windows NTFS. SQLite synchronization and output flushes do not establish power-loss durability, device-cache behavior or a complete-system proof. A transfer can have already published valid encrypted intermediate objects; the journal does not provide one atomic transaction across every layer. Trusted sector-generation state and administrative key custody remain separate responsibilities.

Native API references: [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew), [SetFileInformationByHandle](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle), [FILE_RENAME_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_rename_info), and [AssignProcessToJobObject](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-assignprocesstojobobject).
