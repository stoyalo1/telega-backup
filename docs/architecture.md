# Architecture

The project foundation provides a small Python package and command-line entry point for Linux.

```text
telega-backup/
├── src/telega_backup/  # importable application package
├── tests/              # smoke and synthetic filesystem tests
├── docs/               # requirements and architecture
├── scripts/            # local validation helpers
└── config/             # operator-facing examples
```

## Package boundaries

- `telega_backup.cli`: argument parsing and entry point dispatch.
- `telega_backup.__main__`: module execution support.
- `src/telega_backup/__init__.py`: package metadata.
- `telega_backup.logging_setup` and `telega_backup.redaction` configure console and rotating file output with credential redaction.
- `telega_backup.diagnostics` collects an allowlisted report for CLI and future dashboard use.
- `telega_backup.manifests` defines the repository, server and snapshot identity, protected snapshot and archive content records, and the minimal external transport index. It validates state, identifiers and recovery relationships using the standard library.
- `telega_backup.archive` creates private local TAR payloads from an explicitly selected synthetic source directory. GNU TAR streams into a staging file with SHA-256 and byte counting. Header and capture checks precede atomic publication without overwriting another file.
- `telega_backup.encrypted_archive` reuses TAR capture and atomic publication for encrypted synthetic data. It inspects and hashes the TAR stream, forwards it through Zstandard and age, and records ciphertext integrity. Its verification utility publishes a private TAR on the recovery machine after both subprocesses complete successfully.
- `telega_backup.snapshot_capture` streams age stdout into rolling parts, verifies the staged capture and publishes a new signed snapshot. Its inline callback offers a read-only part to a consumer before capture continues.
- `telega_backup.storage` manages storage policy, private staging, cooperating job limits, crash inspection and durable publication for signed capture, portable transfer and reassembly.
- `telega_backup.archive_parts` streams ciphertext into opaque part files and verifies bytes in the order authenticated by the snapshot reader.
- `telega_backup.snapshot` publishes and verifies signed local snapshots and prepares validated TAR payloads for disposable recovery. `telega_backup.signatures` uses Minisign with signing and trust keys supplied outside the snapshot.
- `telega_backup.recovery` plans extraction from any authenticated snapshot reader. `telega_backup.safe_tar` validates and writes the decrypted stream under private directory descriptors.
- `telega_backup.portable_export` streams signed objects into an optional plain TAR and verifies a staged import using the original signature, signed IDs and checksums.
- `telega_backup.storage_provider` defines opaque object references, transfer sessions and provider capabilities. `telega_backup.local_storage` publishes reference snapshots and `telega_backup.snapshot_transfer` transfers version 1 objects and prepares verified recovery payloads. [Provider design](storage-providers.md)
- `telega_backup.telegram_storage` maps signed objects to bot-scoped document receipts. Its bounded HTTP client handles definite rejections and uncertain acknowledgements separately. [Telegram storage](telegram-storage.md)
- `telega_backup.catalog` defines a provider-independent signed catalog, and `telega_backup.catalog_recovery` verifies it against portable trust and checkpoints. `telega_backup.telegram_catalog` discovers snapshots from pinned messages or known packages and uses the existing verified recovery stream. One cooperating writer journal per scope serializes and reconciles Telegram publication. [Remote catalog](remote-catalog.md)
- `telega_backup.rolling` applies backpressure before the direct-to-parts writer opens another file. Its transfer journal persists intents, acknowledgements, independent readback and cleanup. The local rolling destination publishes the entire version 1 directory atomically. The Telegram destination uses a sequential cold verification phase before catalog publication. [Rolling uploads](rolling-uploads.md)

## Hybrid snapshots

A repository groups servers. Each server has immutable full recovery points made up of components and their independently recoverable archives. Component consistency groups capture application coordination. Dependency edges describe application recovery order within a snapshot. The protected manifest validates references and rejects dependency cycles. Snapshot states distinguish planned or running work, unsuccessful captures and completed recovery points.

## Archive pipeline

The signed producer sends GNU TAR through Zstandard and age into rolling private part files. It inspects and hashes the TAR stream and computes the part and aggregate ciphertext digests as data is written. It verifies the staged bytes, encrypts the protected JSON, signs the transport index and atomically publishes the directory. The signed index binds archive and part IDs, order and integrity, as well as the exact encrypted manifest. A callback receives completed provisional parts synchronously. A slow callback propagates backpressure through the pipeline. Storage providers can map these opaque objects to their own storage. [Backup format](backup-format.md)

The engine reads a live filesystem. Application coordination and database consistency guarantees belong to future worker stages.

## Managed staging and publication

The storage manager creates a dedicated `.telega-staging` root in the configured base or destination parent. A job has a private UUID directory, a versioned ownership marker tied to the root and job inodes, and an exclusive OS lock held on an open directory descriptor. A registry lock coordinates admission and cleanup. Cleanup skips active locks and refuses unrecognized layouts, owners and mount boundaries. In an extraction job it handles links as staged directory entries and never traverses them. Inspection reports counts without paths or credentials. A process killed before creating a valid marker can leave an unrecognized entry for operator inspection. [Linux advisory locks](https://man7.org/linux/man-pages/man2/flock.2.html) [Mount IDs](https://man7.org/linux/man-pages/man5/proc_pid_fdinfo.5.html)

Provider upload uses the existing snapshot staging layout. Provider recovery has a separate marker and layout for temporary verified TARs. It streams signed parts through the standard decryption and decompression pipeline. Recovery publishes the whole selected output atomically after integrity checks.

Admission and writes use application-available blocks and configurable storage limits. Keep staging and publication on the same Linux mount and use a filesystem that supports directory synchronization and `renameat2` with no replacement. Files and relevant staging directories are synchronized before the rename. The destination parent and staging job directory are synchronized after it. A failure at that point raises `PublicationUncertain` and preserves the visible result. Check the expected identity and validate that result before deciding how to proceed. Application-level limits cannot reserve space against unrelated processes. [Available blocks](https://man7.org/linux/man-pages/man3/statvfs.3.html) [Filesystem synchronization](https://man7.org/linux/man-pages/man2/fsync.2.html)

## Recovery planning and safe extraction

Open a `SnapshotDownload` through the local provider or `TelegramCatalog.open_snapshot`. `plan_recovery` independently verifies the signed envelope against the expected snapshot identity and trusted keys, then decrypts the protected manifest with a supplied owner-only age identity. It reads destination and staging information without creating either. The human and JSON previews include required logical object IDs and sizes, dependency closure, destination paths, conflicts, available bytes and the limits of version 1 metadata. The download estimate covers the envelope and selected parts. The extraction estimate uses protected TAR sizes because version 1 has no member inventory. Actual allocation depends on sparse extents, metadata and block size.

Use `component_ids` for a subset or `group_ids` for every member of the listed consistency groups. Both expand transitive component dependencies. A component selection can include only part of a consistency group and the preview flags that case. Omit both arguments for a complete snapshot. A newly published destination has an owner-only wrapper with each archive in its own `<component-id>/<archive-id>/` directory. Keep staging and destination outside provider data and recorded absolute source roots.

```python
from telega_backup.recovery import plan_recovery, restore_snapshot

options = dict(
    expected_identity=expected_snapshot,
    trusted_keys=independent_verification_keys,
    identity_file=recovery_identity_file,
    group_ids=(application_group_id,),
)

with provider.open_snapshot(
    expected_snapshot, trusted_keys=independent_verification_keys
) as reader:
    preview = plan_recovery(reader, new_destination, **options)
    print(preview.to_text())  # Use preview.to_json() for JSON.

# After reviewing the preview, reopen the reader and authorize the new destination.
with provider.open_snapshot(
    expected_snapshot, trusted_keys=independent_verification_keys
) as reader:
    restored = restore_snapshot(reader, new_destination, **options)
```

Execution authenticates again and verifies signed parts and their ordered aggregate. Age and Zstandard feed the TAR parser directly. The extractor checks the complete protected TAR digest and both subprocess exits, then publishes only after all archive trees pass validation. Ciphertext reassembly and a complete plaintext TAR are unnecessary. Pass the same cancellation callback when opening a provider reader and when planning or restoring to cover provider calls and local work. [Independent manual recovery](backup-format.md#manual-emergency-recovery)

The parser admits regular files, directories, contained relative symlinks, and hard links to earlier regular files in the same archive. Parents must appear before children. It rejects path traversal, absolute names, duplicate entries, unsupported structural extensions and special files. It preserves ordinary modes, modification times, safe links, GNU PAX 1.0 sparse extents and supported `user.*` attributes on files and directories. The default recovery policy maps ownership to the recovery account and skips archived ACLs and privileged attributes. Member paths, PAX headers, sparse maps and accumulated metadata have separate bounded limits. Overly large metadata fails closed. [GNU TAR sparse format](https://www.gnu.org/software/tar/manual/tar.html#PAX-Format_002c-Version-1_002e0)

Recovery assumes a trusted unprivileged account and filesystem. Cleanup can reopen owner-identified restrictive directories by descriptor within a marked job. It preserves jobs whose ownership, links or mount cannot be verified. Service activation, in-place restoration and database replay remain deferred.

## Browsing and selective recovery

`browse_archive` reads a signed version 1 archive through any `SnapshotDownload` reader. Supply an independently selected snapshot identity, trusted Minisign keys and an owner-only age identity file. The in-memory `ArchiveContents` becomes available after the complete encrypted stream and every TAR entry pass verification. It exposes direct directory children, entry types, relative paths, sizes, modes and timestamps. Search matches Unicode filenames or relative paths with case folding by default. A future dashboard can keep these results in an authorized recovery session and accept literal paths from the operator. Treat listings and previews as sensitive, including their JSON representations. Keep them out of public output and persistent logs.

```python
from telega_backup.archive_selection import ArchiveSelection
from telega_backup.recovery import browse_archive, plan_recovery, restore_snapshot

options = dict(
    expected_identity=expected_snapshot,
    trusted_keys=independent_verification_keys,
    identity_file=recovery_identity_file,
)

with provider.open_snapshot(
    expected_snapshot, trusted_keys=independent_verification_keys
) as reader:
    contents = browse_archive(reader, archive_id, **options)
    matches = list(contents.search("config/", by="path"))
    selections = (ArchiveSelection(contents, ("config", "notes.txt")),)
    preview = plan_recovery(reader, new_destination, selections=selections, **options)
    print(preview.to_text())  # Use preview.to_json() for structured output.

# After reviewing the preview, reopen the reader for the restore.
with provider.open_snapshot(
    expected_snapshot, trusted_keys=independent_verification_keys
) as reader:
    restored = restore_snapshot(
        reader,
        new_destination,
        selections=selections,
        progress=show_progress,
        **options,
    )
```

Combine any number of file and recursive directory paths from one archive in a selection. To recover paths from another archive, add a selection made from its own browse result. Recovery keeps parent directories and relative paths within each `<component-id>/<archive-id>/` tree. Hard links also bring in their earlier canonical regular file at its original relative path. Symbolic links are preserved without following them and may be dangling when targets are excluded. Use component or consistency-group recovery when application dependencies need to be restored together. Choose a new destination outside the protected source and provider trees on the staging filesystem.

Each browse and restore reads the full ciphertext of every relevant archive, including the tail after an early match. Restore reauthenticates and checks every TAR member against the listing while staging only selected data and its dependencies. Archives outside the selection require no payload download. Preview estimates include signed envelope and archive bytes for transfer, stored file data for selected extraction, and separate logical file sizes including sparse holes. Filesystem blocks and metadata add to the extraction estimate. Progress reports actual archive body bytes processed and completion after publication. The result includes allocated blocks for the recovered tree. Providers can separately use cache and transfer space according to their configured limits.

Version 1 uses a sequential compressed and encrypted stream. A fresh browse followed by a restore therefore requires two full reads of the relevant archive. Future formats could store independently compressed and authenticated blocks or smaller archives, with an encrypted member index and signed references. This would allow authenticating selected ranges without revealing filenames in transport metadata. Existing version 1 archives retain their current recovery procedure.

The same metadata policy applies to file selections, required hard-link targets and their parent directories. [Metadata restoration](#metadata-restoration)

## Metadata restoration

Supply a `MetadataPolicy` to `plan_recovery` to preview the metadata for the requested snapshot, components or paths. The preview reads and authenticates the relevant archives again. Its text and JSON show numeric source and target owners, planned operations, omissions, unsupported metadata and read-only destination detection. Exact write support is established by per-inode readback during recovery. `RecoveryResult.metadata` reports verified operations, omissions and unsupported features. Hard links use the metadata of their canonical regular file because they share an inode.

| Ownership policy | Result |
| --- | --- |
| `current` | Use the effective recovery UID and GID. An explicit ACL policy preserves numeric ACL principals. |
| `exact` | Restore numeric UID and GID, including symlink ownership. Requires the worker. |
| `remap` | Map numeric owners and named ACL principals using explicit UID and GID maps. Missing or conflicting mappings fail recovery. Requires the worker. |

`acls=True` restores POSIX access and default ACLs in GNU PAX text or Linux binary form. When both forms are present their numeric entries must agree. `user_xattrs` permits `user.*` on files and directories. Each sticky, SetUID and SetGID bit requires explicit policy. Set-ID files must be executable and deny write access to group and other users. For file capabilities, authorize individual Linux capability numbers. Recovery supports version 2 `security.capability` on executable regular files that deny group and other write access and carry no Set-ID bits. SELinux labels require an exact label allowlist, an active SELinux mount and a compatible destination policy. Other security labels, other xattr namespaces, symlink xattrs, atime, ctime and creation times are outside the supported restoration scope. `require_complete=True` rejects archived metadata outside the selected policy, apart from the deliberate ownership conversion in `current` mode and timestamps outside the restoration scope. [GNU TAR attributes](https://www.gnu.org/software/tar/manual/tar.html#Extended-File-Attributes) [Linux POSIX ACLs](https://man7.org/linux/man-pages/man5/acl.5.html) [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html)

Use an operator-started worker for foreign ownership, SetUID, SetGID, file capabilities and SELinux labels. `python -m telega_backup.metadata_worker` accepts a dedicated staging base, a launcher-owned Unix socket location, the recovery UID and GID, and the explicitly approved `signed_index_sha256` from the authenticated preview. Pass the full JSON policy from `MetadataPolicy.to_dict()` to worker stdin. The recovery process supplies the same policy and `MetadataWorker(socket_path)` to `restore_snapshot`. Start a new worker for each restore. The process serving the socket needs `CAP_CHOWN`, `CAP_DAC_OVERRIDE` and `CAP_FOWNER`. Add `CAP_FSETID` when allowing SetGID and `CAP_SETFCAP` when allowing file capabilities. Linux security policy and user-namespace mappings can impose further restrictions.

Keep the recovery process unprivileged. Run the worker separately in an isolated, read-only container with a private control volume and only the dedicated recovery staging subdirectory mounted. Keep source data, destination paths, signing keys and age identities outside the worker's mounts. Drop Docker capabilities and add only those required by the policy. The worker listens on one Unix socket for one session and checks kernel peer credentials. The socket is restricted to the authorized recovery UID. That dedicated UID, the installed recovery code producing the plan, the worker launcher, and the mount namespace are trusted. Use isolated recovery storage and prevent other processes from running as that UID. A mount with `nosuid`, `nodev` and `noexec` provides additional isolation. Stored privilege bits or capability bytes are distinct from the runtime privileges a mount, user namespace or kernel policy can grant.

The application submits entries after every relevant archive passes integrity checks. The worker compares the approved policy and exact signed index digest, the locked job marker, staged inode versions, directory ancestry, mount and all hard-link counts. It applies ownership first, then ACLs and ordinary attributes, timestamps and modes, then approved capability and label attributes. Readback precedes publication. If publication fails, the worker reacquires the registry lock and cleans only the still-anchored admitted payload. The unprivileged cleanup path relaxes verified owner-owned directory modes by descriptor. Jobs that cannot be safely attributed or traversed stay private with their marker for review. Audit records contain fixed status values and verified operation counts.

## M01 archive engine review

The verified scope is local file recovery from a signed snapshot. The Python API supports complete snapshot verification, selective archive reassembly, portable export and import, and recovery of all or selected verified TARs. Independent recovery uses Minisign, jq, age, Zstandard and GNU TAR. Recovery of application configuration, user files and database dump fixtures was tested after removing the synthetic source state. Database replay, application startup and service coordination are outside this verification.

Under the tested non-root account, GNU TAR preserved regular and empty files, Unicode names, directory and file modes, nanosecond modification times, symbolic links, hard links, supported ACLs and user extended attributes. Numeric owners are stored in the TAR. Non-root extraction normally assigns ownership to the extracting account. Restoring foreign UID/GID, privileged attributes and security policy state requires compatible filesystem support and authorization. Review link targets before extraction. Access times, creation times and persistent inode numbers depend on the filesystem or are outside the format guarantees.

The archive engine and non-root container recovery ran on Linux AMD64. ARM64 build and runtime verification remain open. The engine needs Linux directory descriptors, sealed in-memory files and the managed staging primitives described above. The standalone file publishers also need hard links. Forced termination and synchronization faults were tested. Physical power-loss verification remains open. [Storage requirements](backup-format.md#managed-capture-and-staging)

Signature verification needs separately provisioned trust keys. A compromised online key can sign forged data. A valid signature covers the authenticated bytes and can be replayed. Supply an independently trusted expected snapshot identity when the recovery point is known. Remote recovery can verify catalog continuity against an independently retained checkpoint. Host-level signing protection and checkpoint distribution remain deployment responsibilities. The supported workflow uses disposable synthetic data. [Signing and recovery keys](recovery-keys.md#signing-keys-and-trust) [Recovery bootstrap](remote-catalog.md#emergency-recovery-kit)

## Deferred architecture

Later milestones should keep machine-specific configuration out of the package and separate discovery from mutation. Mount discovery, service orchestration, database adapters and production restoration need independently testable boundaries.

## Deployment boundaries

The non-root application container provides `/config`, `/data` and `/staging` through named volumes. Its Debian runtime includes GNU TAR. The CLI runs on demand, and port `8765` is reserved for the future dashboard. [Non-root archive limitations](backup-format.md#experimental-local-tar-capture)

Deployment roles are separated as follows.

- **Application** owns configuration and coordinates work requests. The future dashboard runs at this boundary with application-level permissions.
- **Privileged backup worker** performs explicitly authorized operations on selected filesystems, containers and service data. Its separate identity limits privileged access to the work it is assigned.
- **Telegram Bot API service** is an optional unprivileged container with a private guard and separate outbound access. Prefer guarded outbox uploads for self-hosted rolling captures. Multipart serves as the fallback and carries envelope and catalog documents. API working state and temporary files stay on server-only volumes. [Telegram deployment](telegram-storage.md#install-with-docker-compose-or-dockge)

Application processes can emit to Docker logs or use private file rotation. The Telegram API container disables access logs and Docker log collection to protect the token-bearing HTTP routes.
