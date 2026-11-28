# Requirements

## Approved foundation requirements

- Develop Telega Backup in English.
- License the project under GPL-3.0-only.
- Target foundation version 0.0.1.
- Support Python 3.12 or newer; do not make Python 3.14 mandatory.
- Support Linux local development in VS Code.
- Approve AMD64 and ARM64 as target architectures; test status must remain separately documented.
- Use the initial Ubuntu 24.04 LTS, ext4 and Docker Compose production baseline only for later integration work.

## Archive and recovery requirements

- Preserve provider-independent recovery with standard Linux tools, trusted Minisign verification keys and age recovery identities kept separately from the backup host.
- Stream encrypted data with bounded buffers, configurable compression and conservative storage checks on the actual destination filesystem. Avoid staging a second full copy during multipart capture.
- Use least privilege, owner-only staging and explicit secret exclusion. Protect active jobs, refuse unknown artifacts and filesystem boundaries during cleanup, and preserve original data and completed snapshots.
- Verify ciphertext and authenticated metadata before publication. Synchronize data and directories, publish atomically without overwriting, and report uncertainty if post-publication synchronization fails.
- Test capture and independent recovery with allocated synthetic data and exercise disk, process, publication and trust failures. Record filesystem, privilege and architecture limits.
- Preserve exact signed snapshot objects across providers. Verify stored bytes before local publication. For immutable remote storage, catalog only complete acknowledgements and record the strength of the storage verification separately.
- Transfer ciphertext only through approved storage destinations. Record acknowledgement and independent retrieval evidence separately, and preserve references needed to investigate uncertain transfers.
- Recover remote discovery from signed catalog objects and independently held verification keys. Verify continuity to a trusted checkpoint when available and require an expected snapshot identity for recovery.
- Bound rolling capture by part count and bytes. Persist upload intents, readback evidence and cleanup state. Release local encrypted parts only after independently retrieved bytes verify and the receipt is durable.

## Deferred engineering requirements

- Multiple mounted filesystems.
- Docker named volumes and bind mounts.
- PostgreSQL, MySQL, MariaDB, SQLite and Redis.
- Docker Compose application dependencies.
- Backup datasets larger than 100 GB.
- Production storage configuration across filesystems.
- Recovery onto different hardware, including ARM64 verification.

These requirements remain open for production integration.
