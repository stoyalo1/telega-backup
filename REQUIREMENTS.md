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
- Preserve exact signed snapshot objects across providers. Require independent verification of stored data before publication, and recover discovery from provider storage and separately held trust records.
- Transfer ciphertext only through approved storage destinations. Record acknowledgement and independent retrieval evidence separately, and preserve references needed to investigate uncertain transfers.

## Deferred engineering requirements

- Multiple mounted filesystems.
- Docker named volumes and bind mounts.
- PostgreSQL, MySQL, MariaDB, SQLite and Redis.
- Docker Compose application dependencies.
- Backup datasets larger than 100 GB.
- Production storage configuration across filesystems.
- Recovery onto different hardware, including ARM64 verification.

These requirements remain open for production integration.
