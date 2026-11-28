# Decisions

- **DEC-001:** Project documentation and implementation are in English.
- **DEC-002:** Telega Backup is licensed GPL-3.0-only.
- **DEC-003:** The approved foundation version is 0.0.1.
- **DEC-004:** Python 3.12 is the minimum supported Python version; Python 3.14 is not mandatory.
- **DEC-005:** Local development is in VS Code on Linux; Codex CLI standalone is not required.
- **DEC-006:** AMD64 and ARM64 are approved target architectures, but neither is claimed tested until executed in each environment.
- **DEC-007:** The approved stack is Python, setuptools, unittest, Bash, GitHub Actions, Docker and Docker Compose. No global dependencies will be used.
- **DEC-008:** Production backup functionality remains deferred beyond M00-001.
- **DEC-009:** Public documentation must exclude real hostnames, usernames, private network details, credentials and personal information.
- **DEC-010:** The default Git branch is renamed from `master` to `main`.
- **DEC-011:** Create the initial local Git commit only after all pre-commit validation checks pass.
- **DEC-012:** Use `uv` for Python dependency and virtual environment management in M00-002.
- **DEC-013:** Introduce automated code quality and security pre-commit hooks in M00-002.
