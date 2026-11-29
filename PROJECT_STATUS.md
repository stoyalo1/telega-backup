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
- Logging, shareable CLI diagnostics and reusable synthetic fixtures are published. [Logging and diagnostics](docs/diagnostics.md)
- All 37 local tests passed on Python 3.12.16. The installed diagnostics command and private file logging passed in the non-root AMD64 image. Both hosted Python jobs and the secret scan passed for the published commit. [CI run](https://github.com/stoyalo1/telega-backup/actions/runs/46098251232)

## M01-001

- The owner approved hybrid component-based snapshots. The version 1 format and typed manifests cover the repository, server, snapshot and component hierarchy, application consistency groups, archive parts and dependency references. [Backup format](docs/backup-format.md)
- Experimental TAR capture uses disposable synthetic data. Capture handles SIGINT and SIGTERM and publishes complete archives with owner-only access. The Linux AMD64 image passed an independent archive extraction smoke test using its existing non-root user.
- Published. Both hosted Python jobs and the secret scan passed. [CI run](https://github.com/stoyalo1/telega-backup/actions/runs/46102461993)

## M01-002

- Streaming Zstandard compression and native age encryption are implemented for synthetic TAR payloads. The producer accepts public recipients, records SHA-256 and size, and publishes complete ciphertext atomically. [Backup format](docs/backup-format.md)
- Independent recovery passed locally and in the non-root Debian AMD64 image. The published milestone passed hosted CI. [CI run](https://github.com/stoyalo1/telega-backup/actions/runs/46104628365)
- Recovery identity handling and key rotation are documented. [Recovery keys](docs/recovery-keys.md)

## M01-003

- Local snapshots now bind encrypted manifests and ordered ciphertext parts to a detached Minisign signature. Splitting, full snapshot verification and selected archive reassembly are available through the Python API. [Backup format](docs/backup-format.md)
- Independent recovery and tamper rejection passed, including the installed non-root AMD64 runtime. The milestone is published and passed hosted CI. [CI run](https://github.com/stoyalo1/telega-backup/actions/runs/46106765792)

## M01-004

- Optional portable TAR export and verified import preserve the original signatures and ciphertext. The multipart format remains the default. [Portable format](docs/backup-format.md#optional-portable-tar)
- Complete and selective recovery passed with Telega Backup and independent GNU/Linux tools on a disposable multi-application snapshot. The non-root AMD64 Docker smoke test passed. ARM64 and production recovery verification remain open. [Archive engine review](docs/architecture.md#m01-archive-engine-review)
- Published. Both hosted Python jobs and the secret scan passed. [CI run](https://github.com/stoyalo1/telega-backup/actions/runs/46108430648)

## M01-005

- The final archive engine milestone adds direct-to-parts capture, managed staging for capture, export, import and reassembly, registered-secret exclusion and explicit publication durability results.
- The Linux AMD64 benchmark measured approximately half the peak staging bytes for a fully allocated 1 GiB synthetic fixture. Independent recovery continues to use the signed version 1 format. [Backup format](docs/backup-format.md) [Threat model](docs/threat-model.md)
- The non-root AMD64 image passed signed capture, portable export and import, reassembly and independent recovery. ARM64 and physical power-loss verification remain open.
- Published. Hosted CI passed. [CI run](https://github.com/stoyalo1/telega-backup/actions/runs/46111074627)

## M02-001

- The local provider streams and verifies signed version 1 objects, publishes snapshots without overwriting, and discovers and recovers them after loss of local application state. [Storage providers](docs/storage-providers.md)
- The local suite passed 225 tests on Python 3.12.16. The non-root AMD64 image passed independent discovery, verified object download, and full and selective recovery in a fresh process.
- Published. Hosted CI passed. [CI run](https://github.com/stoyalo1/telega-backup/actions/runs/46113026157)

## M02-002

- The Telegram adapter transfers signed version 1 documents to an approved private channel and records object receipts. The optional Compose service runs the official Bot API in local mode. [Telegram storage](docs/telegram-storage.md)
- On Python 3.12.16, 140 targeted tests passed, including 36 mocked Telegram cases. Both AMD64 images built, and the non-root API server responded on a disposable internal Docker network.
- Published. Hosted CI passed. [CI run](https://github.com/stoyalo1/telega-backup/actions/runs/46165921859)

## M02-003

- A separately signed catalog supports pinned, explicit-reference and offline package discovery. A public-key configuration and independent checkpoint support recovery without the original application state. Catalog publication uses a single writer journal for crash and acknowledgement reconciliation. [Remote catalog](docs/remote-catalog.md)
- Mocked Telegram tests verified generation changes, freshness checks and full and selective version 1 recovery. The non-root AMD64 runtime passed the offline catalog and recovery smoke. [Live verification](docs/remote-catalog.md#live-verification)
- Published. Hosted CI passed. [CI run](https://github.com/stoyalo1/telega-backup/actions/runs/46168887864)

## M02-004

- Rolling capture uses bounded encrypted staging, independent byte verification and durable reconciliation. Telegram uploads retain local ciphertext while waiting for a sequential cold reader. The catalog follows verification of the complete signed snapshot. [Rolling uploads](docs/rolling-uploads.md)
- In the 512 MiB allocated-data local run, application staging including journals peaked at 19.7 MiB. Capture, transfer and verification ran at 42.3 MiB/s. [Telegram storage budgets](docs/telegram-storage.md#rolling-uploads)
- The 201 targeted tests passed on Python 3.12.16. The offline non-root AMD64 image passed local and mocked Telegram catalog recovery after part release.
- Published. Hosted CI passed. [CI run](https://github.com/stoyalo1/telega-backup/actions/runs/46171593936)

## M02-005

- The small and full-part live Telegram drills passed on AMD64. The full-part drill sent one encrypted part of exactly 1,900,000,000 bytes. After sequential handover it verified six objects from a fresh cache, released the verified parts and published a signed catalog. A fresh application instance matched the original digests for full and selective recovery. [Owner runbook](docs/telegram-live-test.md)
- The Bot API finalizes downloads within one files mount and exposes only the document subdirectory to clients. Bounded rolling cold verification remains open. [Verification design](docs/telegram-verification-design.md)
- Published. The pytest import correction passed both hosted Python jobs and the secret scan. [CI run #18](https://github.com/stoyalo1/telega-backup/actions/runs/46181798408)

## M02-006

- A read-only verifier bot received its own file reference in the private test channel. The optional TDLib reader then verified eight encrypted parts through a three-part application window, released each cache copy after durable verification, and supported signed catalog recovery from a fresh application and API cache. [Verifier design](docs/telegram-verification-design.md)
- The protected-outbox experiment measured the HTTP spool reduction for equal-size small uploads. The deployment uses protected file-backed credentials and keeps multipart as the default. [Telegram storage](docs/telegram-storage.md)
- Published. Both hosted Python jobs and the secret scan passed. [CI run #20](https://github.com/stoyalo1/telega-backup/actions/runs/46186395382)

## M02-007

- The Compose guard isolates local-path sends to checked ciphertext in a restricted outbox. Guarded outbox is preferred for the self-hosted rolling profile with separate verifier state. Keep multipart as the fallback. [Compose and Dockge deployment](docs/telegram-storage.md)
- The AMD64 moderate and full-part drills passed, including independent native verification of a 1,900,000,000-byte part, live pin discovery and full and selective recovery from fresh application and API state. ARM64 remains unverified. [Measured live evidence](docs/telegram-verification-design.md)
- Published at `773e41c`. Python 3.12, Python 3.14 and the secret scan passed. [Hosted CI](https://github.com/stoyalo1/telega-backup/actions/runs/46205270838)

## M03-001

- Recovery planning authenticates the signed snapshot, expands dependencies and consistency groups, and previews destinations and capacity without creating them.
- The secure extractor streams age and Zstandard output into a private tree and publishes only a complete verified version 1 restore to a new destination. Existing verified TAR recovery remains available. [Recovery design](docs/architecture.md#recovery-planning-and-safe-extraction)
- The 238 targeted tests passed on Python 3.12.16. The offline non-root AMD64 test recovered a 96 MiB allocated fixture and a second component with matching sizes and digests. Peak staging was 96.05 MiB.
- Additional native aggregate readback remains a performance opportunity. ARM64, retention and catalog rollover remain open. [Storage roadmap](ROADMAP.md#m02-007--final-remote-recovery-validation)
- Published at `d72c9d8`. Python 3.12, Python 3.14 and the secret scan passed. [Hosted CI](https://github.com/stoyalo1/telega-backup/actions/runs/46207499529)

## M03-002

- The recovery API browses fully authenticated version 1 archives and previews file and recursive directory selections. Restore validates every member of the selected archives and publishes a new destination only after the complete streams verify. [Selective recovery design](docs/architecture.md#browsing-and-selective-recovery)
- The 257 targeted tests passed on Python 3.12.16. In the offline AMD64 test, browsing and recovering a 32 KiB file each read about 96.06 MiB of ciphertext across nine parts. Recovery used 68 KiB of peak allocated staging.
- Published at `5dd4372`. Hosted CI passed on the published commit. [Hosted CI](https://github.com/stoyalo1/telega-backup/actions/runs/46209800143)

## M03-003

- Recovery supports current, exact and remapped numeric ownership, POSIX ACLs and explicitly authorized Linux privilege metadata. The worker is scoped to one authenticated recovery job and verifies metadata before publication. [Metadata restoration](docs/architecture.md#metadata-restoration)
- Owned restrictive directories can be cleaned by descriptor. Unverifiable jobs remain private for review.
- The 144 targeted tests passed on Python 3.12.16. An offline AMD64 test independently confirmed foreign and remapped owners, ACLs, xattrs, mode bits and file capabilities. The worker refused a required SELinux label on the test host. Active-policy relabeling and ARM64 validation remain open.

## Remaining verification tasks

- Cold-cache dependency installation.
- ARM64 Docker build and runtime verification.
- First scheduled Dependabot checks.

## Foundation scope

The development environment, hooks, CI and Docker deployment support foundation work. Use the software with disposable test data.
