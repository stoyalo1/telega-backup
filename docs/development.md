# Development Environment

## Scope

Telega Backup development is for the Python foundation. Production backup, restore, Telegram, database, Docker orchestration and dashboard functionality are not implemented by M00-002.

## Supported environment

- Linux is the primary supported development environment.
- Python 3.12 is the standard development runtime.
- Python 3.14 may also be tested in an isolated environment, but no compatibility is claimed beyond tested runtimes.
- AMD64 and ARM64 are approved targets but require separate executed verification.

## Tools

Required tools are Git and uv. This milestone was validated with uv 0.13.10. Use the existing installation if `uv --version` succeeds. The official Astral installer puts uv in the user's local tool directory. Do not use `sudo`, system package managers or global Python package installation.

Official uv installation:

```sh
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Verify the installation:

```sh
uv --version
```

If an existing `uv` installation is missing from `PATH`, run `export PATH="$HOME/.local/bin:$PATH"` or invoke `"$HOME/.local/bin/uv"` directly.

## Python 3.12 setup

The repository contains `.python-version` with `3.12`. uv installs and manages the runtime locally.

```sh
uv python install 3.12
uv sync --locked
```

The lock file `uv.lock` is intended to be committed and must not be edited manually. Run `uv lock --check` to confirm that it matches the dependency declarations.

## Dependencies

Runtime and development dependencies are separated by `project.dependencies` and `dependency-groups.dev`. The project currently has no runtime dependencies. `pyproject.toml` records the supported development tool version ranges, and `uv.lock` records the resolved versions. Use uv to update the declarations and regenerate the lock.

```sh
uv add RUNTIME_PACKAGE
uv add --dev DEVELOPMENT_PACKAGE
uv lock
uv sync --locked
```

Replace the example package names with the dependency you need. To remove a dependency, use `uv remove PACKAGE_NAME` or `uv remove --dev PACKAGE_NAME`, then rerun `uv lock` and `uv sync --locked`.

## Testing

```sh
uv run pytest
uv run pytest --cov=telega_backup --cov-report=term-missing
bash scripts/validate-foundation.sh
```

Coverage measures the foundation package under `src/telega_backup`. The Bash validator uses the local project environment when present and can run the source smoke tests with an available Python 3.12 or newer.

Tests do not require production servers, real Telegram credentials or elevated privileges.

## Formatting and linting

```sh
uv run ruff check .
uv run ruff format --check .
uv run ruff format .
```

Ruff targets Python 3.12 syntax. Generated environments, caches and build directories are excluded.

## Static type and security checks

```sh
uv run mypy src
uv run bandit -c pyproject.toml -r src
```

Bandit excludes tests, virtual environments and build artifacts. A finding must be corrected or documented as a justified false positive.

## Pre-commit hooks

Keep `uv` on `PATH` in the environment that runs Git, including when committing from an editor. Install the hooks in the local repository.

```sh
uv run pre-commit install
uv run pre-commit run --all-files
```

The Ruff lint, Ruff format and mypy hooks run through `uv run --locked`. They use the same tool versions from `uv.lock` as manual `uv run` commands. The remaining checks use pinned upstream hook revisions for whitespace, EOF, YAML/TOML validation, merge conflicts, large files and Gitleaks. Hook analysis runs locally.

`pre-commit run --all-files` uses Git's indexed file list. Review newly created files before adding them. Gitleaks checks the staged content when the hook runs. For pre-staging validation, copy the intended project files into a disposable Git repository, stage them there and run the hooks in that copy.

## CLI

```sh
uv run telega-backup --check
uv run telega-backup --version
uv run python -m telega_backup --check
uv run python -m telega_backup --version
```

The expected foundation output is `Telega Backup foundation: ready`, and the expected version is `telega-backup 0.0.1`.

## Continuous integration

Open the [CI workflow runs](https://github.com/stoyalo1/telega-backup/actions/workflows/ci.yml) or the pull request's **Checks** tab. Select the failing job and open its first failed step. The test jobs show the Python version, and the secret scan reports findings with secret values redacted.

For a test failure, reproduce the failed step with the same Python version. For example, use `uv sync --locked --python 3.14` and `uv run --locked --python 3.14 pytest` for the Python 3.14 job. For a lockfile error, run `uv lock --check` and compare `pyproject.toml` and `uv.lock` in the change. Dependabot checks uv and GitHub Actions dependencies monthly and limits open version-update pull requests.

## Clean environment

Review the Git file list first. The following commands reproduce the environment from tracked and non-ignored files in a fresh temporary directory.

```sh
(
  set -euo pipefail
  clean_dir=$(mktemp -d)
  trap 'rm -rf -- "$clean_dir"' EXIT
  git ls-files --cached --others --exclude-standard --deduplicate -z |
    tar --null --no-recursion -cf - -T - |
    tar -xf - -C "$clean_dir"
  cd "$clean_dir"
  before=$(sha256sum uv.lock)
  uv sync --locked
  uv run python --version
  uv run telega-backup --check
  uv run telega-backup --version
  uv run pytest
  uv run ruff check .
  uv run ruff format --check .
  uv run mypy src
  uv run bandit -c pyproject.toml -r src
  bash scripts/validate-foundation.sh
  test "$before" = "$(sha256sum uv.lock)"
)
```

The temporary copy is removed when the sequence exits. Keep the copy local.

## Local development records

Save each task specification before implementation at `docs/specifications/<MILESTONE>/<TASK-ID>.md`. Read the saved specification when resuming work and ask the project owner for a copy if it is missing. Save completion reports at `docs/reports/<MILESTONE>/<TASK-ID>-completion-report.md` and keep debugging and corrective reports in the same milestone directory. Preserve historical reports and their evidence.

Both directories are excluded from public commits. Verify the ignore rules and Git index separately before publication. Other project documentation remains under `docs/`.

## Secrets and local configuration

Never place real Telegram credentials, private keys, database passwords or personal infrastructure details in source or public documentation. Keep `.env` files and private material outside the repository. `.vscode/`, `.venv/`, virtual environment backups and generated artifacts must remain excluded unless explicitly approved for publication.

## Common errors

- **Wrong Python runtime:** check `.python-version` and `uv python find 3.12`. Install a user-local runtime with `uv python install 3.12` if needed, then rerun `uv sync --locked`.
- **Lock file changed unexpectedly:** compare the lock file hash and review dependency constraints before committing it.
- **Pre-commit cannot download hooks:** verify network access and pinned repository availability; do not disable the hook to obtain a passing result.
- **Ruff reports a formatting difference:** run `uv run ruff format .`, inspect the diff, and rerun checks.
- **Mypy reports a new mismatch:** add the narrowest appropriate annotation or fix the incorrect type rather than enabling `ignore_errors`.
- **A secret fixture is reported:** remove or replace it with synthetic placeholders and never use real credentials.

## Recommended validation sequence

```sh
uv lock --check
uv sync --locked
uv run pytest
uv run pytest --cov=telega_backup --cov-report=term-missing
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run bandit -c pyproject.toml -r src
uv run pre-commit install
uv run pre-commit run --all-files
uv run telega-backup --check
uv run telega-backup --version
uv run python -m telega_backup --check
uv run python -m telega_backup --version
bash scripts/validate-foundation.sh
git diff --check
```
