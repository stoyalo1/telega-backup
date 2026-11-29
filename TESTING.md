# Testing

## Risk-based testing

Match checks to the risk and scope of the change.

| Change | Checks |
| --- | --- |
| Minor changes | Run only relevant functional checks and review the affected files. |
| Ordinary features | Run targeted unit and regression tests. |
| Critical backup, encryption, integrity, security, retention or recovery changes | Run comprehensive tests and exercise failure paths with failure injection. |

Delegate routine automated checks to CI. Reuse results for unchanged behavior and use existing development environments and validation scripts where practical. Use coverage to find meaningful gaps in behavior and failure-path tests. Coverage percentages serve as evidence for the scope tested.

## Continuous integration

CI runs pytest and installed CLI smoke checks with locked uv dependencies on Python 3.12 and 3.14. Ruff, mypy and Bandit run in the Python 3.12 job. A separate Gitleaks job scans Git history. See the [development guide](docs/development.md#continuous-integration) for finding and diagnosing runs.

## Foundation validation

Use `bash scripts/validate-foundation.sh` for changes that affect the foundation's structure, metadata, CLI or safeguards. It checks required files and directories, licensing, version consistency, CLI entry points, ignore rules, secret patterns and whitespace in tracked and untracked project files. Private development archives remain outside the text scan. The [development guide](docs/development.md) lists the available checks.

## Negative fixtures

Regression tests use synthetic fixtures for incorrect metadata, console failures, missing required files, disabled ignore rules, secret patterns and whitespace violations. The fixtures also verify that the validator skips local archives and clean up on exit. Use disposable fixtures for failure injection.

## Logging and diagnostic tests

The pytest suite checks log levels and formats, rotation and file failures, redaction, diagnostic safety and CLI compatibility. `tests/conftest.py` supplies disposable nested trees, empty files and directories, binary and Unicode fixtures, permissions, a relative symbolic link and synthetic credentials for reuse in future tests.

## Archive and manifest tests

Run `uv run --locked pytest tests/integration/test_archive.py tests/integration/test_manifests.py` for format and capture changes. Archive tests use GNU TAR to extract into disposable Linux directories, compare contents and metadata, and exercise interrupted and incomplete captures and output conflicts. ACL tests need `setfacl`, `getfacl` and filesystem support. Pytest reports skips for unavailable metadata features.

Run `uv run --locked pytest tests/integration/test_encrypted_archive.py` with GNU TAR, Zstandard, age and age-keygen available on `PATH`. The tests require the encryption utilities and generate disposable recovery identities outside the capture source.

Run `uv run --locked pytest tests/integration/test_archive_parts.py tests/integration/test_snapshot.py` for signed snapshots. CI installs `age`, `zstd`, `acl`, `minisign` and `jq` on both Python matrix runners. Snapshot tests use synthetic signing keys and execute the documented Bash recovery procedure with the standalone Linux utilities.

The portable recovery tests exercise the complete capture, signed publication, export, import and extraction lifecycle after removing the synthetic source tree. They also cover selective recovery, independent GNU TAR unpacking, malformed exports and failed publication. They run in the regular pytest suite with the same system utilities.

Run `uv run --locked pytest tests/integration/test_streaming_snapshot.py` for changes to the direct ciphertext writer and managed staging. The suite covers provisional part boundaries and integrity, independent recovery, version 1 portable round trips, user-available storage, injected disk and quota failures, process exit failures and a real SIGKILL during active capture. It also checks OS lock enforcement, conservative cleanup, alias and symlink rejection, and synchronization failures before and after publication.

Compare storage and memory using actually allocated synthetic data and identical source, part size and compression settings. Record sampling methodology, peak bytes and elapsed time. Record filesystem fault injection, actual forced termination and any power-loss testing separately.

Run `uv run --locked pytest tests/integration/test_storage_provider.py` for changes to provider transfers. Tests use disposable snapshots and check stored-byte verification, bounded downloads, full and selective recovery after original state loss, corrupted or substituted objects, cancellation, storage limits and publication uncertainty. Run the affected archive and staging regression suites when their shared code changes.

Run `uv run --locked pytest tests/integration/test_telegram_storage.py` for changes to the Telegram adapter. The suite mocks API responses and uses generated age ciphertext. It covers private destination checks, retry limits, ambiguous sends, cancellation, file-path protection, redaction, staging and cache limits, and cold-cache verification states. Validate the optional Compose profiles and pinned Bot API image offline. Live tests need separately authorized test credentials and a dedicated test channel.

Run `uv run --locked pytest tests/integration/test_remote_catalog.py tests/integration/test_telegram_storage.py` for catalog changes. The catalog tests use actual age and Minisign with mocked Telegram responses. They exercise missing pins, package and checkpoint rejection, journal reconciliation, and full and selective recovery from a fresh provider using independently retained trust. Run the offline non-root AMD64 recovery smoke for changes to the installed catalog path. [Live verification](docs/remote-catalog.md#live-verification)

Run `uv run --locked pytest tests/integration/test_rolling_transfer.py` for changes to part buffering, cleanup and the rolling journal. Fixtures block uploads at the count and byte limits, lose acknowledgements, corrupt or withhold readback, inject disk and signing failures, and kill a capture after an upload becomes durable. Check version 1 recovery after local part removal and verify the installed offline AMD64 workflow. Measure allocated application staging and process-tree memory on a real allocated synthetic fixture. Track Telegram server cache, spool and verification-volume usage separately during authorized live tests. [Rolling Telegram verification](docs/telegram-storage.md#rolling-uploads)

Run `uv run --locked pytest tests/integration/test_telegram_live_harness.py` and `uv run --locked python scripts/telegram_live.py check` for the drill. The tests mock Telegram and cover consent, sequential handover, sanitized reports, storage sampling and recovery without the uploader's mounts. The full-part boundary is exercised at reduced scale. The live small and full-part trials require separate owner authorization. [Controlled Telegram drill](docs/telegram-live-test.md)

Run `uv run --locked pytest tests/integration/test_telegram_gateway.py tests/integration/test_telegram_verifier.py` for changes to the guard or native verifier. Validate the `telegram`, `telegram-cli` and `telegram-rolling` profiles with placeholders. Authorized rolling drills should use allocated fixtures exceeding the configured window and measure application staging, HTTP spool, verifier files and state, and combined allocation without counting a shared outbox inode twice. Use fresh state and API volumes for recovery. [Verifier design](docs/telegram-verification-design.md)

For safe extraction, run `uv run --locked pytest tests/integration/test_safe_recovery.py tests/integration/test_remote_catalog.py`. Exercise both signed malicious inputs and interrupted restores. Verify the recovery preview leaves destinations untouched, and run the installed non-root AMD64 path on allocated disposable data when changing the streaming or publication code. [Recovery design](docs/architecture.md#recovery-planning-and-safe-extraction)

For browsing and file selection, include `tests/integration/test_selective_recovery.py`. Exercise late authentication failure and malicious unselected entries after selected data has reached staging. Measure archive body bytes and allocated staging while restoring a small file from a larger dense archive. Include archive parts read, selected logical size, and whether the provider needs separate cache space. [Selective recovery design](docs/architecture.md#browsing-and-selective-recovery)

Run `uv run --locked pytest tests/integration/test_metadata_recovery.py tests/integration/test_selective_recovery.py` for ownership, ACL, xattr and cleanup changes. POSIX ACL checks use the CI-provisioned `getfacl` and `setfacl`. Validate foreign ownership and privileged readback offline in separate AMD64 application and worker containers, using synthetic volumes and the minimum capabilities from the approved policy. Include denied policy, unavailable features and failed publication. [Worker boundary](docs/architecture.md#metadata-restoration)

## Environment reporting

For Python tests, record the runtime used. Claim compatibility only for environments and architectures where checks ran.

## Development records

Keep implementation prompts and completion reports concise. Summarize changes, tests, results, blockers, decisions and Git status. Include detailed command logs only when troubleshooting failures. Save specifications in `docs/specifications/<MILESTONE>/` and reports in `docs/reports/<MILESTONE>/`. Check the staged file list for intended additions and local-only records before publication.

## M00-002 acceptance results

On Linux AMD64, pytest collected and passed 11 tests with zero failures and zero skips on Python 3.12.16. Statement coverage for `telega_backup` was 100% across 18 statements with no uncovered lines. The Bash validator passed both unittest discovery runs with 8 and 11 tests. Pytest and the Bash validator also passed on Python 3.14.4 in an existing isolated environment.

Ruff lint and format checks, mypy, Bandit, and all 10 pre-commit hooks passed. Gitleaks scanned committed history and intended working files, and the installed hook rejected a staged synthetic token in a disposable repository. All seven negative safeguard fixtures returned a nonzero exit code with the expected diagnostics.

The project manager accepted M00-002 and its finalization report. Ruff and mypy hooks use `uv run --locked` to share tool versions with manual checks.

The clean locked install reused a populated package cache on AMD64. Cold-cache dependency installation and ARM64 build and runtime verification remain open. Hosted CI evidence for subsequent milestones is recorded in [Project Status](PROJECT_STATUS.md).
