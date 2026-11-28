# Engineering requirements

## Supported environment

- Support Python 3.12 as the minimum runtime version.
- Use Ubuntu 24.04 LTS with ext4 system and data drives and Docker Compose as the initial production test baseline. Expect the host to run multiple self-hosted applications.

## Requirements for later milestones

Implementation of these capabilities is deferred beyond M00-001.

- Support backup sources on multiple mounted filesystems.
- Support Docker named volumes and bind mounts.
- Support backup and recovery for PostgreSQL, MySQL, MariaDB, SQLite and Redis.
- Account for Docker Compose application dependencies during backup and recovery.
- Handle backup datasets larger than 100 GB.
- Allow operators to configure temporary storage directories.
- Keep compression and encryption resource use suitable for a host running multiple applications.
- Support recovery onto different hardware.
