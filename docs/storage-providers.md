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

The optional Telegram provider implements the same object interface with document uploads and caller-retained receipts. The independent catalog supports discovery after receipt loss. Cache verification remains distinct from independent remote retrieval. [Telegram storage](telegram-storage.md)

The rolling target interface accepts provisional version 1 parts before the signed envelope exists. Independent readback controls local part release. The local target stores parts directly in a private incoming provider directory and makes the complete directory visible atomically. Telegram acknowledges uploads and retains application parts until a cold reader verifies them. The rolling workflow verifies the complete signed set before catalog publication. [Rolling upload interface](rolling-uploads.md)

<a id="proposed-remote-catalog"></a>

## Remote catalog

Version 1 catalogs bind complete acknowledged snapshots and their exact object integrity and provider references to an independently trusted signature. Append-only generations preserve previous entries and reference their signed predecessors. Providers with immutable uploads and reads can publish the signed catalog after all snapshot objects are acknowledged. Telegram uses one authoritative writer journal and a discoverable pin. A provider without conditional creation needs shared writer coordination for each scope.

Independently retain the verification keys, checkpoint generation and digest, and a known catalog locator or copy. Keep storage credentials and age identities in separate protected custody. Recovery follows authenticated locators and verifies the original version 1 snapshot. A checkpoint limits rollback to that generation. An independent snapshot copy protects availability. [Catalog protocol and bootstrap](remote-catalog.md)

## Future persistent job state

A future database can cache job and object receipts. Keep the catalog and bootstrap material sufficient to rebuild discovery without that database.

| Record | Required fields |
| --- | --- |
| Transfer job | Job and attempt IDs, provider instance, operation, snapshot identity, expected envelope digest, phase, byte totals, start and transition times, cancellation intent, last sanitized error, and lease data for competing workers. |
| Object transfer | Job and logical object IDs, expected size and SHA-256, provider locator or resumable receipt when supported, transferred bytes, independently verified size and digest, phase and last error. |
| Publication receipt | Snapshot identity, envelope digest, provider commit locator, catalog generation and checkpoint digest when applicable, publication result and verification time. |

Store progress separately from integrity and completion. Persist the intent to publish before attempting it. Record completion only with durable publication evidence. After a crash at publication, reconcile the immutable identity and envelope digest against the provider before retrying. Resume only when a provider can establish what bytes it retained. Keep errors and receipts free of credentials and private identity contents. Version and migrate the eventual schema with Alembic when SQLite integration is assigned. Rolling captures currently use private versioned file journals. The Telegram catalog keeps a separate durable writer journal.
