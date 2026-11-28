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

Future backup, restore, database, Docker, storage, encryption, scheduling, and transfer implementations should use separate modules rather than expanding the CLI module.

## Deferred architecture

Later milestones should keep machine-specific configuration out of the package and separate discovery from mutation. Mount discovery, service orchestration, database adapters, compression, encryption, temporary storage, and restoration each need independently testable boundaries.
