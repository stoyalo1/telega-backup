# Requirements

## Approved foundation requirements

- Develop Telega Backup in English.
- License the project under GPL-3.0-only.
- Target foundation version 0.0.1.
- Support Python 3.12 or newer; do not make Python 3.14 mandatory.
- Support Linux local development in VS Code.
- Approve AMD64 and ARM64 as target architectures; test status must remain separately documented.
- Use the initial Ubuntu 24.04 LTS, ext4 and Docker Compose production baseline only for later integration work.

## Deferred engineering requirements

- Multiple mounted filesystems.
- Docker named volumes and bind mounts.
- PostgreSQL, MySQL, MariaDB, SQLite and Redis.
- Docker Compose application dependencies.
- Backup datasets larger than 100 GB.
- Configurable temporary storage directories.
- Resource-conscious compression and encryption.
- Portable recovery onto different hardware.

These deferred requirements are recorded here and are not implemented by M00-001 or M00-001-FIX-001.
