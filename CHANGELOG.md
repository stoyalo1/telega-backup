# Changelog

## 0.0.1 — M03-003

- Preview and restore numeric ownership, POSIX ACLs and supported Linux extended metadata under an explicit policy. Record verified operations and omissions.
- Apply authorized privileged metadata after authentication through a single-job worker with descriptor-relative validation and cleanup.

## 0.0.1 — M03-002

- Browse and search fully authenticated version 1 archives through the recovery API.
- Preview and recover individual files and recursive directories to a new destination, including required hard-link targets. Validate unselected entries and the complete encrypted stream before publication.
- Report archive bytes processed, selected stored and logical sizes, and recovered tree allocation.

## 0.0.1 — M03-001

- Preview authenticated recovery for whole snapshots, selected components and consistency groups with transitive dependencies.
- Stream verified version 1 ciphertext into a private, descriptor-anchored extraction tree and publish it atomically after authentication and filesystem checks.
- Open authenticated snapshot readers from signed catalogs for planning and safe extraction. Preserve the existing TAR recovery interfaces.

## 0.0.1 — M02-007

- Isolate the raw Telegram Bot API behind a request guard and add optional ciphertext-only local-path uploads for managed rolling parts.
- Add a Compose rolling profile for native TDLib verification with separate bot credentials, volume isolation and configurable limits.
- Validate guarded rolling upload and signed catalog recovery with fresh application state and Bot API storage. Document retention constraints and catalog rollover.

## 0.0.1 — M02-004

- Stream encrypted parts to local and Telegram targets through a bounded part window and configurable upload concurrency and rate.
- Journal object attempts, exact receipts, independent verification, local cleanup and final publication. Reconcile lost replies using existing stored objects.
- Seal the version 1 envelope after capture, verify the complete signed snapshot and publish the Telegram catalog last.

## 0.0.1 — M02-003

- Add a bounded, append-only signed catalog and a portable public-key and checkpoint configuration for recovery.
- Discover Telegram catalogs through the private-channel pin, an explicit locator or a saved package. Journal catalog sends for crash and response-loss reconciliation.
- Recover complete or selected components from original version 1 objects without the uploader's local state.

## 0.0.1 — M02-002

- Add bounded Telegram document transfers, private-channel validation and typed upload outcomes.
- Add an optional pinned local Bot API service and isolated document cache for Compose and Dockge.
- Document Telegram receipts, cold retrieval, cache ownership and recovery limits.

## 0.0.1 — M02-001

- Define provider capabilities, streaming object sessions and typed transfer states and failures.
- Publish immutable signed version 1 snapshots in a private local store and recover verified TARs without assembling ciphertext files.
- Document provider discovery, independent catalog freshness and future transfer persistence.

## 0.0.1 — M01-005

- Stream age ciphertext directly into signed version 1 snapshot parts and verify the staged bytes before publication.
- Enforce free-space, staging and concurrency limits during capture, portable transfer and reassembly. Add owner-identified staging inspection and cleanup after interruption.
- Reject known secret aliases from capture, synchronize final publication and distinguish uncertain durability from a pre-publication failure.
- Record storage measurements, portable recovery evidence and the archive engine threat model.

## 0.0.1 — M01-004

- Add portable TAR export and verified import for signed snapshots, preserving the signed metadata and ciphertext bytes.
- Prepare full or selected TAR payloads for disposable recovery and verify their protected plaintext integrity before publication.
- Validate the capture-to-extraction lifecycle with a synthetic server, independent GNU/Linux utilities and the non-root AMD64 image.

## 0.0.1 — M01-003

- Stream encrypted archives into opaque parts, with per-part and aggregate integrity and atomic no-overwrite reassembly.
- Publish completed snapshots with encrypted content manifests and detached Minisign signatures over the finalized transport indexes.
- Document independent emergency recovery and signing key rotation. Add Minisign to Docker and the integration-test workflow.

## 0.0.1 — M01-002

- Stream synthetic GNU TAR captures through configurable Zstandard and native age public-key encryption, with manifest integrity records and atomic ciphertext publication.
- Verify decryption and decompression before publishing a private recovery TAR. Document recovery identity storage and rotation.
- Provide the archive utilities in Docker and CI. Test independent recovery, pipeline failures, cancellation and fully allocated streaming data.

## 0.0.1 — M01-001

- Define the approved hybrid snapshot format with independently recoverable archives, protected metadata and minimal transport indexes.
- Add versioned manifests for snapshot states, archive identities, consistency groups and component dependencies, with structural and reference validation.
- Add an experimental owner-only GNU TAR capture command and clean cancellation. Verify independent extraction, Linux metadata, sparse files and checksums, including a non-root Docker smoke test.

## 0.0.1 — M00-005

- Add configurable console and rotating file logs with UTC timestamps and credential redaction.
- Add human-readable and JSON diagnostics to the CLI and document persistent Docker logging.
- Add reusable synthetic filesystem and credential fixtures and complete the combined foundation review.

## 0.0.1 — M00-004

- Add a multi-stage Python 3.12 slim Debian image with a locked, non-root CLI installation.
- Add a Compose profile for one-shot commands and configurable named volumes for `/config`, `/data` and `/staging`.
- Document Docker installation, Dockge use and future application, worker and Telegram Bot API boundaries.

## 0.0.1 — M00-003

- Configure GitHub Actions to test Python 3.12 and 3.14 with locked uv dependencies and verify the installed CLI on Ubuntu. Run Ruff, mypy, Bandit and Gitleaks once per workflow run.
- Add monthly Dependabot updates for uv and GitHub Actions, a CI status badge, and workflow troubleshooting guidance.

## 0.0.1 — M00-001-FIX-001

- Corrected project licensing to GPL-3.0-only.
- Corrected the foundation version to 0.0.1.
- Added or restored required governance and project management documents.
- Recorded approved requirements and architecture targets without claiming unperformed tests.
- Added required repository directories and placeholder files.
- Strengthened foundation validation for license, version, structure, secrets and untracked whitespace.
- Added license and version regression coverage.

## 0.0.1 — M00-002 (accepted for local development)

- Added a uv-managed Python 3.12 development environment and a dependency lockfile for version control.
- Added pytest, coverage, Ruff, mypy, Bandit and pre-commit development tooling.
- Added pinned Gitleaks and other lightweight pre-commit hooks.
- Added developer setup documentation and reproducible validation commands.
- Added validator regression checks for failed console commands and untracked safeguard violations.
- Unified the development and Git hook versions of Ruff and mypy through the uv lockfile.
- Organized local completion reports and task specifications by milestone and excluded the archives from public Git commits.
- Preserved GPL-3.0-only metadata, version 0.0.1 and the existing CLI entry points.

## 0.0.0 — M00-001 foundation

- Added the initial Python package and CLI foundation.
- Added preliminary smoke tests and CI configuration.
- Recorded deferred backup and recovery requirements.
