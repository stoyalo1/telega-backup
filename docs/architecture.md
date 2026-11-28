# Foundation Architecture

M00-001 establishes a small Python package and command-line entry point only.

```text
telega-backup/
├── src/telega_backup/  # importable application package
├── tests/              # foundation smoke tests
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

Future backup, restore, database, Docker, storage, encryption, scheduling, and transfer implementations should use separate modules rather than expanding the CLI module.

## Deferred architecture

Later milestones should keep machine-specific configuration out of the package and separate discovery from mutation. Mount discovery, service orchestration, database adapters, compression, encryption, temporary storage, and restoration each need independently testable boundaries.

## Deployment boundaries

M00-004 packages the CLI as a non-root application container with `/config`, `/data` and `/staging` available through named volumes. The CLI runs on demand, and port `8765` is reserved for the future dashboard. Backup functionality remains deferred.

Future deployments separate these roles:

- **Application** owns configuration and coordinates work requests. The future dashboard runs at this boundary with application-level permissions.
- **Privileged backup worker** performs explicitly authorized operations on selected filesystems, containers and service data. Its separate identity limits privileged access to the work it is assigned.
- **Telegram Bot API service** handles Telegram transfers through a separate service boundary. It receives transfer inputs from the application and uses credentials from a protected mechanism.

Processes can emit to Docker logs for collection or write to distinct log directories. File rotation is local to each process. Diagnostic reports carry directory metadata and recent log timestamps and severity for sharing across these boundaries.
