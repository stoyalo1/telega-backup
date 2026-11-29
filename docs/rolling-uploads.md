# Rolling encrypted uploads

Rolling capture streams GNU TAR through Zstandard and age into bounded ciphertext parts. A part upload begins after the file and its directory entry are synchronized. The producer waits before opening another part when the upload and verification window is full. The capture writes no plaintext archive or assembled ciphertext file. After all capture processes exit successfully, the writer encrypts the manifest and signs the version 1 transport index. It then sends the sealed envelope. Independent verification checks every required object and the ordered archive digests before snapshot publication. [Version 1 format](backup-format.md)

## Resource limits

| Setting | Default and behavior |
| --- | --- |
| `RollingPolicy.part_size` | 1,900,000,000 bytes per part. Keep the value within the target's object limit. |
| `maximum_parts` | Three local parts, including the part being generated and any acknowledged parts still awaiting readback. |
| `maximum_buffer_bytes` | Defaults to part size times the part count limit, or 5,700,000,000 bytes with both defaults. Each new file reserves one full part before capture continues. |
| `concurrent_uploads` | One per capture. The upload count can grow up to the configured part count and a maximum of 32. |
| `bytes_per_second` | Unlimited by default. When set, workers share a per-capture limit on application upload payload bytes, including the envelope. Bot API server traffic has its own resource limits. |
| `StoragePolicy` | Manages free-space reserve, allocated staging, I/O buffer size and cooperating capture jobs. Budget filesystem overhead, metadata and journal records separately from the ciphertext window. |

Use a durable owner-only workspace outside the source and provider data. A shared staging directory and an allocated staging limit can bound total managed usage across captures. A single capture's limits include its retained files. Abandoned captures and their durable journal records can accumulate. The local provider needs storage for the full destination snapshot, including unpublished objects. It writes these directly into a private incoming directory that becomes the standard version 1 directory at publication.

If a target cannot verify readback yet, the app retains its ciphertext parts. It seals the snapshot if the capture fits within the configured limits. If opening another part would exceed a limit, it aborts the capture and preserves the outstanding data. With a dedicated native Telegram verifier, verified parts are released during capture and the upload can span multiple windows. [Telegram verification and storage](telegram-storage.md#rolling-uploads)

## Journal and reconciliation

Each identity has an owner-locked, versioned journal. A durable intent records the object ID, size, SHA-256 and attempt ID before the send. An acknowledgement records the exact locator. Missing responses leave an uncertain attempt. Unexpected failures keep the intent for inspection. Within one logical attempt, the Telegram client may retry a definite rejection or a connection that failed before sending. There is no automatic replay of an ambiguous send.

A separate reader must stream the exact bytes from destination storage and match the size and SHA-256. The writer synchronizes the verification receipt, including its retrieval origin, before authorizing cleanup. Cleanup checks the private, same-mount part and its bytes again, and synchronizes the removal. The journal records cleanup separately. An independently verified part is provisional until the signed snapshot and all its objects verify. The Telegram catalog is published last.

Inspect `inspect_rolling_transfer(workspace, identity)` after interruption. Use `reconcile_rolling_object` with an approved locator and an independent reader. It checks the existing intent and retrieves the candidate without sending it. For a sealed capture, `submit_rolling_metadata` can send the envelope objects that have no prior attempt, using the original upload destination. Resolve in-doubt attempts before continuing. `finish_rolling_snapshot` reads the complete signed set before publication. Catalog sends that lost their acknowledgement can be resolved with `reconcile_rolling_telegram_catalog` using the exact posted signed entry and the catalog writer's retained intent.

A stopped capture without a sealed envelope cannot resume its TAR or age byte stream. Use a new snapshot identity for a new capture. Reconciliation may still identify the existing provisional objects. Generic staging cleanup skips rolling jobs, including unlocked abandoned jobs. Unverified, unknown or partial files require operator review. If the guarded outbox has an unresolved lease, stop the guard and the raw API before inspecting the alias. Preserve the original part, independently confirm any candidate remote bytes and the original inode, and retire only the resolved alias before standard reconciliation reopens the staged part. Previous snapshots and catalog generations are preserved. [Guarded upload workflow](telegram-storage.md#guarded-local-path-uploads)

## Local provider example

Supply a draft manifest, an existing owner-only workspace, a local provider and independently provisioned keys.

```python
from telega_backup.rolling import capture_rolling_snapshot
from telega_backup.rolling_local import local_rolling_target

with local_rolling_target(provider, draft.identity) as target:
    result = capture_rolling_snapshot(
        draft,
        workspace,
        target,
        recipients=public_recipients,
        signing_key=signing_key,
        signing_public_key=verification_key,
    )
```

The local target independently reads its synchronized provider files and publishes with an atomic no-overwrite rename. Use the existing provider APIs or standard Linux tools to recover the completed snapshot. For reconciliation with that target after a restart, open `local_rolling_target(..., create=False)`. [Standard recovery](backup-format.md#manual-emergency-recovery)
