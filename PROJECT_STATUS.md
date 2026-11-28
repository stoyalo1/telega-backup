# Project Status

The project owner on GitHub is `Stoyalo1`.

## M00-001

- Foundation implementation: complete.
- Corrective implementation M00-001-FIX-001: complete and validated.
- M00-001: recorded as conditionally accepted by the project manager. The initial local foundation commit is present.

## M00-002

- The project manager accepted M00-002 and its finalization report. The project owner approved the milestone commit and publication to GitHub.
- Python 3.12.16 is the validated standard runtime. Python 3.14.4 passed pytest and foundation validation in an existing isolated environment.
- uv 0.13.10 recreated the development environment from `uv.lock` without changing the lockfile. The lockfile is intended for version control.
- Editable installation, GPL-3.0-only metadata, console and module invocations, and a local wheel passed verification.
- On Linux AMD64, pytest passed 11 tests and measured 100% statement coverage of the foundation package. See [TESTING.md](TESTING.md) for details.
- Ruff, mypy, Bandit, Gitleaks, all configured pre-commit hooks, and the negative safeguards passed validation.
- Ruff and mypy Git hooks use the development tools resolved by `uv.lock`.
- Development reports and specifications are stored locally under `docs/reports/M00/` and `docs/specifications/M00/`.

## M00-003

- CI and monthly Dependabot updates for uv and GitHub Actions are committed and published.
- The hosted Python 3.12, Python 3.14 and secret scan jobs passed for M00-003. [CI run](https://github.com/stoyalo1/telega-backup/actions/runs/46093951103)

## M00-004

- The Docker and Compose CLI foundation is committed and published. Both hosted Python jobs and the secret scan passed. [CI run](https://github.com/stoyalo1/telega-backup/actions/runs/46095893992)
- The deployment prepares named storage volumes and reserves port 8765 for the future dashboard. Backup functionality remains deferred.
- The Linux AMD64 image built successfully. The installed CLI, non-root runtime and writable Compose volumes passed smoke checks. ARM64 build and runtime verification remain pending.

## M00-005

- The owner combined the original M00-005, M00-006 and M00-007 into the final foundation task.
- Logging, shareable CLI diagnostics and reusable synthetic fixtures are implemented. The foundation awaits project manager review. [Logging and diagnostics](docs/diagnostics.md)
- All 37 local tests passed on Python 3.12.16. The installed diagnostics command and private file logging passed in the non-root AMD64 image. Hosted M00-005 verification awaits publication.

## Remaining verification tasks

- Cold-cache dependency installation.
- ARM64 Docker build and runtime verification.
- First scheduled Dependabot checks.

## Foundation scope

The development environment, hooks, CI and Docker deployment support foundation work. Backup, restore, database and Telegram integration are deferred. Use the software with disposable test data.
