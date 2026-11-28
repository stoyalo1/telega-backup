# Telega Backup

[![CI](https://github.com/stoyalo1/telega-backup/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/stoyalo1/telega-backup/actions/workflows/ci.yml)

Telega Backup is a Python foundation for creating portable backups of Linux-hosted applications and their data.

> [!WARNING]
> Telega Backup is experimental software. Use it only with test data.

The project owner on GitHub is `Stoyalo1`.

## Status

The foundation is version **0.0.1**. The Python API supports experimental signed capture and disposable recovery. Production backup, service restoration and remote transfer remain deferred. [Backup format and recovery](docs/backup-format.md)

## License

Telega Backup is licensed under **GPL-3.0-only**. See `LICENSE` for the full GNU General Public License version 3 text.

## Requirements

- Python 3.12 or newer
- Git
- uv
- Linux

See [TESTING.md](TESTING.md) for the Python versions and architectures tested.

## Docker

Build and smoke-test the CLI image using the [Docker installation guide](docs/installation.md). The Compose setup also supports a Dockge-managed stack directory.

## Local setup

Use uv for dependency and virtual-environment management. Install a user-local Python 3.12 with `uv python install 3.12` if needed.

```sh
uv sync --locked
uv run telega-backup --check
uv run telega-backup --version
```

The complete developer workflow, dependency updates and validation sequence are documented in [`docs/development.md`](docs/development.md).

## Diagnostics

Run `uv run --locked telega-backup diagnostics` for a human-readable report or add `--json` for structured output. [Logging and diagnostics guide](docs/diagnostics.md)

## Validation

```sh
bash scripts/validate-foundation.sh
```

## Governance

Permanent implementation rules and reporting requirements are in `AGENTS.md`. Approved requirements and decisions are in `REQUIREMENTS.md` and `DECISIONS.md`.

## Public repository boundaries

Keep private hostnames, usernames, network details, infrastructure inventories, credentials and personal information out of public documentation and configuration files.

## Engineering requirements

See [`docs/engineering-requirements.md`](docs/engineering-requirements.md) for the target requirements that are documented but deferred beyond M00-001.
