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
- `telega_backup.archive_parts` streams ciphertext into opaque part files and verifies bytes in the order authenticated by the snapshot reader.
- `telega_backup.snapshot` publishes and verifies signed local snapshots and prepares validated TAR payloads for disposable recovery. `telega_backup.signatures` uses Minisign with signing and trust keys supplied outside the snapshot.
- `telega_backup.portable_export` streams signed objects into an optional plain TAR and verifies a staged import using the original signature, signed IDs and checksums.

## Hybrid snapshots

A repository groups servers. Each server has immutable full recovery points made up of components and their independently recoverable archives. Component consistency groups capture application coordination. Dependency edges describe application recovery order within a snapshot. The protected manifest validates references and rejects dependency cycles. Snapshot states distinguish planned or running work, unsuccessful captures and completed recovery points.

## Archive pipeline

The encrypted producer pipes GNU TAR through Zstandard and age to ciphertext staging. Its manifest result provides both payload and ciphertext integrity. The snapshot publisher optionally splits each archive, encrypts the protected JSON, signs the finalized external index and atomically publishes the completed directory. The signed index binds archive and part IDs, order and integrity, as well as the exact encrypted manifest. Storage providers, including a future Telegram adapter, can map the opaque objects to their own storage. Recovery uses trusted metadata and standard Linux tools. [Backup format](backup-format.md)

The engine reads a live filesystem. Application coordination and database consistency guarantees belong to future worker stages.

## M01 archive engine review

The verified scope is local file recovery from a signed snapshot. The Python API supports complete snapshot verification, selective archive reassembly, portable export and import, and recovery of all or selected verified TARs. Independent recovery uses Minisign, jq, age, Zstandard and GNU TAR. Recovery of application configuration, user files and database dump fixtures was tested after removing the synthetic source state. Database replay, application startup and service coordination are outside this verification.

Under the tested non-root account, GNU TAR preserved regular and empty files, Unicode names, directory and file modes, nanosecond modification times, symbolic links, hard links, supported ACLs and user extended attributes. Numeric owners are stored in the TAR. Non-root extraction normally assigns ownership to the extracting account. Restoring foreign UID/GID, privileged attributes and security policy state requires compatible filesystem support and authorization. Review link targets before extraction. Access times, creation times and persistent inode numbers depend on the filesystem or are outside the format guarantees.

The archive engine and non-root container recovery ran on Linux AMD64. ARM64 build and runtime verification remain open. The engine needs Linux directory descriptors, sealed in-memory files, hard links for file publication and `renameat2` no-replace support for directory publication. Atomic publication protects visibility and existing destinations. Power-loss durability of destination directory entries has yet to be verified. A forced termination may leave an owner-only staging path for inspection.

The producer currently stages each complete ciphertext before splitting it. A future sink could stream age output directly into bounded part files and compute every part digest and the aggregate digest as it writes. The signed index and atomic snapshot publication would still follow successful completion of every required capture. [Storage requirements](backup-format.md#optional-portable-tar)

Signature verification needs separately provisioned trust keys. A compromised online key can sign forged data. A valid signature covers the authenticated bytes and can be replayed. Supply an independently trusted expected snapshot identity when the recovery point is known. Trusted catalog freshness and host-level signing protection remain deployment concerns. The supported M01 workflow uses disposable synthetic data. [Signing and recovery keys](recovery-keys.md#signing-keys-and-trust)

## Deferred architecture

Later milestones should keep machine-specific configuration out of the package and separate discovery from mutation. Mount discovery, service orchestration, database adapters, temporary storage policy and production restoration need independently testable boundaries.

## Deployment boundaries

The non-root application container provides `/config`, `/data` and `/staging` through named volumes. Its Debian runtime includes GNU TAR. The CLI runs on demand, and port `8765` is reserved for the future dashboard. [Non-root archive limitations](backup-format.md#experimental-local-tar-capture)

Future deployments separate these roles:

- **Application** owns configuration and coordinates work requests. The future dashboard runs at this boundary with application-level permissions.
- **Privileged backup worker** performs explicitly authorized operations on selected filesystems, containers and service data. Its separate identity limits privileged access to the work it is assigned.
- **Telegram Bot API service** handles Telegram transfers through a separate service boundary. It receives transfer inputs from the application and uses credentials from a protected mechanism.

Processes can emit to Docker logs for collection or write to distinct log directories. File rotation is local to each process. Diagnostic reports carry directory metadata and recent log timestamps and severity for sharing across these boundaries.
