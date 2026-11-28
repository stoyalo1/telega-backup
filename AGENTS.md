# Telega Backup — Agent Governance

## Scope and authority

- Implementation engineers work only on the explicitly assigned milestone or fix task.
- Do not redesign or rebuild existing repositories.
- Preserve existing working functionality and documented decisions.
- Do not progress to M00-002 or M00-003 while M00-001 corrective work is under review.

## Permanent restrictions

- Never access production servers or production data.
- Never use real Telegram credentials or personal data.
- Never include private infrastructure details, hostnames, usernames, credentials or personal information in public repository documentation.
- Never install global dependencies, acquire root privileges, or modify system configuration.
- Never commit or push unless the project owner explicitly approves it.
- Do not implement production backup, restore, database, Docker orchestration or transfer functionality during M00-001.
- Keep all changes reviewable and record every command and validation result.

## Approved project decisions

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

## Engineering requirements

The implementation must eventually consider multiple mounted filesystems, Docker named and bind mounts, PostgreSQL, MySQL, MariaDB, SQLite, Redis, Docker Compose dependencies, datasets larger than 100 GB, configurable temporary storage, resource-conscious compression/encryption, and portable recovery onto different hardware. These remain deferred requirements unless explicitly assigned.

## Testing expectations

- Retain existing smoke tests.
- Add targeted regression tests for defects and metadata discrepancies.
- Run the foundation validation script and all available tests.
- Report the Python version used for every test execution.
- A failure must produce a nonzero exit code and useful diagnostics.
- Validation must cover untracked files; ordinary tracked-diff checks are insufficient.
- No test may permanently corrupt or modify working project files.
- Do not disable or remove failing tests to obtain a passing result.

## Completion reporting

A task completion report must contain: task ID, implementation status, repository location, complete directory tree, files created, files modified, commands executed, tests executed, actual results and exit codes, warnings/errors, security considerations, assumptions, owner questions, Git status and recommended next task. Stop after the assigned task and await project manager review.
