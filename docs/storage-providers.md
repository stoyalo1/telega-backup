# Storage providers

The provider interface transfers the exact encrypted objects and signed metadata of a version 1 snapshot. Snapshot identity and signing trust come from Telega Backup. Providers report directory listing, atomic publication, deletion and resumable transfer capabilities. A provider can implement discovery with a catalog and publish through a commit record even when its object store only supports immutable uploads and reads.

## Local filesystem provider

Use a dedicated existing directory owned by the service account with mode 0700, on a Linux filesystem that supports directory synchronization and atomic no-replace rename. The provider publishes completed snapshots under `<repository-id>/<server-id>/<snapshot-id>/` in the standard version 1 layout. Each part is an object addressed by its opaque part UUID. The index, signature and encrypted manifest have snapshot-scoped identifiers derived from the snapshot UUID and their fixed roles. Implementations can translate logical IDs to provider-specific locators without changing the signed archive format. [Version 1 layout](backup-format.md#archive-envelope-and-transport-layout)

```python
from telega_backup.local_storage import LocalStorageProvider
from telega_backup.snapshot_transfer import upload_snapshot

provider = LocalStorageProvider(provider_root)
index = upload_snapshot(provider, captured_snapshot, trusted_keys=[verification_key])

reopened = LocalStorageProvider(provider_root)
recovered = reopened.recover_snapshot(
    index.identity,
    recovery_directory,
    trusted_keys=[verification_key],
    identity_file=recovery_identity,
)
```

Recovery can reconstruct the snapshot identity through `discover_snapshots(repository_id, server_id, trusted_keys=...)` or take an identity from independent records. Discovery authenticates signed metadata. Object reads verify the ciphertext. A corrupt catalog entry raises an error, and known identities can still be opened directly. Pass `component_ids` to recover selected components. The provider streams each selected archive from its signed parts into age and Zstandard. Recovery stages the verified TARs in a private destination outside the store. Inspect and extract the TARs with GNU TAR in an empty disposable directory. The same stored snapshot directory also supports manual emergency recovery with Linux tools. [Independent recovery](backup-format.md#manual-emergency-recovery)

`begin_upload` takes an authenticated envelope and stages its three metadata objects. `upload_object` consumes each required part from a binary stream through EOF. `publish` rereads stored data, verifies the signature, per-object integrity and signed aggregate digests, synchronizes files and directories, and publishes atomically without overwriting. The local implementation supports discovery and atomic publication. Deletion and resumption are unavailable. Abandoning an upload context discards its private staging.

Use `open_snapshot` to enumerate authenticated object records and `download_object` to read bounded chunks. A download is provisional until the stream has been fully consumed and the context closes successfully. Stage any derived output until verification succeeds. Library recovery does this automatically and checks both the signed ciphertext aggregate and the authenticated TAR size and digest.

Upload progress reports object bytes and snapshot verification phases. Downloads report bytes and verification per object. Cancellation is cooperative and can abort the transfer before publication. Recovery produces no visible output on pre-publication failure. `TransferUncertain` means publication may be visible and needs verification against the expected identity. Reconcile the existing result before retrying. The local provider uses `StorageManager` for upload staging and recovery destinations. Configure the free-space reserve, maximum staged bytes, concurrent jobs and buffer through `StoragePolicy`. Upload staging defaults to the provider root on the same mount as publication. Recovery accepts a separate storage policy for its output filesystem. [Managed staging](architecture.md#managed-staging-and-publication)

The optional Telegram provider implements the same object interface with document uploads and caller-retained receipts. Discovery uses those receipts, and cache verification remains distinct from independent remote retrieval. [Telegram storage](telegram-storage.md)

## Proposed remote catalog

Publish an immutable versioned catalog record only after required objects have been uploaded and independently verified. Use a signed catalog entry binding repository, server and snapshot IDs, the transport index SHA-256, its detached signature and encrypted manifest locators, and the mapping from logical object IDs to opaque locators. Bind mappings to the signed index and its object integrity records. An independently trusted catalog key authenticates the catalog. Continue to verify the original Minisign signature and use age for recovery. Catalog records carry no source paths, plaintext filenames or credentials.

Use append-only checkpoints with a catalog epoch, increasing sequence number and previous checkpoint hash. A usable checkpoint references complete catalog entries. A provider lacking atomic rename or directory listing can use a commit-last record, with a separately distributed checkpoint locator and digest. Providers lacking conditional creation need an externally coordinated single writer or durable conflict resolution. Interruptions before the commit record can leave unreferenced immutable objects. Recovery ignores them. A successful upload receipt alone cannot establish complete publication.

For recovery after total local state loss, retain a separate bootstrap record with the store access configuration, repository and server IDs, a known checkpoint locator and digest, and trusted verification keys. Keep credentials and age identities in separate protected recovery custody. Verify the checkpoint and catalog before resolving object references, then verify the version 1 snapshot independently. An offline record or separate trusted witness should retain the latest accepted epoch, sequence and checkpoint digest. Recovery rejects older or divergent checkpoints against that reference. Without a recent independent checkpoint, a valid older catalog can still be replayed. Independent copies address storage loss and deletion. Remote catalog transport and checkpoint distribution remain design work.

## Future persistent job state

A future database can cache job and object receipts. Keep the catalog and bootstrap material sufficient to rebuild discovery without that database.

| Record | Required fields |
| --- | --- |
| Transfer job | Job and attempt IDs, provider instance, operation, snapshot identity, expected envelope digest, phase, byte totals, start and transition times, cancellation intent, last sanitized error, and lease data for competing workers. |
| Object transfer | Job and logical object IDs, expected size and SHA-256, provider locator or resumable receipt when supported, transferred bytes, independently verified size and digest, phase and last error. |
| Publication receipt | Snapshot identity, envelope digest, provider commit locator, catalog epoch and checkpoint digest when applicable, publication result and verification time. |

Store progress separately from integrity and completion. Persist the intent to publish before attempting it. Record completion only with durable publication evidence. After a crash at publication, reconcile the immutable identity and envelope digest against the provider before retrying. Resume only when a provider can establish what bytes it retained. Keep errors and receipts free of credentials and private identity contents. Version and migrate the eventual schema with Alembic when SQLite integration is assigned. This milestone uses in-memory sessions and provider-visible files.
