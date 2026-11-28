# Telega Backup

Telega Backup is a Python foundation for creating portable backups of Linux-hosted applications and their data.

Project owner: Stoyalo1

## Status

The repository is at milestone **M00-001**, foundation version **0.0.1**. M00-001 corrective implementation is awaiting project manager acceptance. Backup, restore, database, Docker, compression, encryption, scheduling, and remote-transfer features are intentionally not implemented.

## License

Telega Backup is licensed under **GPL-3.0-only**. See `LICENSE` for the full GNU General Public License version 3 text.

## Requirements

- Python 3.12 or newer
- Git
- Linux or another POSIX-like development environment

Python 3.14 is supported for development but is not a mandatory project dependency.

## Local setup

Run the CLI directly from the checkout with Python 3.12 or newer.

```sh
PYTHONPATH=src python3 -m telega_backup --check
PYTHONPATH=src python3 -m telega_backup --version
```

To install the `telega-backup` command, use a Python installation with `venv` and `pip` support.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
telega-backup --check
telega-backup --version
```

## Validation

```sh
bash scripts/validate-foundation.sh
```

## Governance

Permanent implementation rules and reporting requirements are in `AGENTS.md`. Approved requirements and decisions are in `REQUIREMENTS.md` and `DECISIONS.md`.

## Public repository boundaries

Do not add hostnames, usernames, private network details, infrastructure inventories, credentials, or personal information to public documentation or configuration files.

## Engineering requirements

See [`docs/engineering-requirements.md`](docs/engineering-requirements.md) for the target requirements that are documented but deferred beyond M00-001.
