# Telega Backup — Agent Governance

## Scope and authority

- Implementation engineers work only on the explicitly assigned milestone or fix task.
- Do not redesign or rebuild existing repositories.
- Preserve existing working functionality and documented decisions.
- Do not progress to M00-002 or M00-003 while M00-001 corrective work is under review.

## Permanent restrictions

- Never access production servers or production data.
- Never use real Telegram credentials or personal data.
- Keep private infrastructure details, hostnames, private usernames, credentials and personal information out of public repository documentation.
- Never install global dependencies, acquire root privileges, or modify system configuration.
- Never commit or push unless the project owner explicitly approves it.
- Do not implement production backup, restore, database, Docker orchestration or transfer functionality during M00-001.
- Keep changes reviewable and summarize validation results.

## Approved project decisions

- The approved public GitHub owner handle is `Stoyalo1`.
- Project language: English.
- License: GPL-3.0-only.
- Foundation version: 0.0.1.
- Minimum Python version: 3.12.
- Local development: Linux in VS Code; standalone Codex CLI is not required.
- Approved architecture targets: AMD64 and ARM64. Targets are not claimed tested unless executed.
- Initial production target: Ubuntu 24.04 LTS, ext4 system/data drives and Docker Compose, with multiple self-hosted applications.
- Approved technology stack: Python 3.12+, setuptools, unittest, Bash validation, GitHub Actions, Docker and Docker Compose. Node.js/npm are development tools only unless a later task explicitly adds frontend work.

## Security

- Use environment variables or protected secret mechanisms for credentials in later implementations.
- Never store private keys, Telegram tokens or database passwords in source files or public examples.
- Public examples must contain placeholders only.
- Encryption keys must not be stored beside encrypted backups as an implicit policy.
- Retain native age encryption, Minisign signatures and independently trusted verification keys for signed snapshots. Keep private recovery identities off the capture host.
- Keep signing keys and registered secrets outside selected data. Require explicit evidence that registered secrets and their aliases are excluded.
- Use least privilege and owner-only staging. Verify ownership markers, OS locks and mount boundaries before cleanup. Preserve active jobs, unknown artifacts, original data and completed snapshots.

## Engineering requirements

Production integration must consider multiple mounted filesystems, Docker named and bind mounts, PostgreSQL, MySQL, MariaDB, SQLite, Redis, Docker Compose dependencies, datasets larger than 100 GB and portable recovery onto different hardware.

Keep bounded streaming and independent recovery with standard Linux tools as permanent requirements. Measure regressions using allocated synthetic datasets. Check available storage and staging limits during writes, verify and synchronize before atomic no-overwrite publication, and report durability uncertainty for a visible output when synchronization fails.

## Testing expectations

- Match validation to the risk and scope of the change. Run only relevant functional checks for minor changes.
- Use targeted unit and regression tests for ordinary features, defects and metadata changes.
- Reserve comprehensive testing and failure injection for critical backup, encryption, integrity, security, retention and recovery functionality.
- Delegate routine automated checks to CI and reuse results for unchanged behavior. Use existing environments and validation scripts where practical.
- Use coverage to identify meaningful gaps. Prioritize tests that exercise important behavior, risks and failure paths.
- Retain existing smoke tests.
- Report the Python version for Python tests that run.
- A failure must produce a nonzero exit code and useful diagnostics.
- Validation must cover untracked files; ordinary tracked-diff checks are insufficient.
- No test may permanently corrupt or modify working project files.
- Do not disable or remove failing tests to obtain a passing result.

## Development records

- Save every assigned development specification before implementation as `docs/specifications/<MILESTONE>/<TASK-ID>.md`.
- Read the saved task specification when resuming interrupted work. If the required specification is unavailable, request it from the project owner.
- Do not search unrelated user documents, private account directories or unrelated conversation histories for project requirements.
- Save completion, debugging and corrective task reports in `docs/reports/<MILESTONE>/`. Name completion reports `<TASK-ID>-completion-report.md`.
- Preserve historical reports and their validation evidence. Compare duplicates and record any differences before resolving them.
- Keep `docs/reports/` and `docs/specifications/` out of public commits. Check both the ignore rules and the Git index before publication.

## Completion reporting

- Keep implementation prompts and completion reports concise.
- Summarize changes, tests, results, blockers, decisions and Git status. Include detailed command logs only when troubleshooting failures.
- Stop after the assigned task and await project manager review.
