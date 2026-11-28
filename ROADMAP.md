# Roadmap

## M00-001 — Foundation

Record repository governance, licensing, version metadata, package layout and smoke validation. Complete implementation is awaiting project manager acceptance after FIX-001.

## M00-001-FIX-001 — Foundation corrections

Correct license, version, governance, structure and validation discrepancies. Await project manager review.

## M00-002 — Accepted

The project manager accepted the reproducible uv-managed development environment and its finalization report. The project owner approved the milestone commit and publication to GitHub.

## M00-003 — Published and verified on GitHub

The CI workflow and Dependabot configuration are published. The hosted CI matrix and secret scan passed.

## M00-004 — Published and verified on GitHub

The CLI image and Compose configuration passed local AMD64 smoke checks, and the published commit passed hosted CI. ARM64 build and runtime checks remain open.

## M00-005 — Published and verified on GitHub

The owner combined the original M00-005, M00-006 and M00-007 into this task. Logging, diagnostics and reusable synthetic fixtures are published. The hosted CI matrix and secret scan passed.

## M01-001 — Hybrid snapshots and archive foundation

Specify full, immutable component-based recovery points and implement versioned manifests and local TAR capture for synthetic data. Application consistency groups and dependency metadata establish the recovery relationships. The format leaves room for future incremental and differential backups, deduplication, multiple servers and storage providers. The published commit passed hosted CI.

## M01-002 — Streaming compression and encryption

Stream GNU TAR payloads through Zstandard and age for synthetic capture. Verify private recovery with standard tools, record encrypted archive integrity, and provide the archive utilities in Docker and CI. The published commit passed hosted CI.

## M01-003 — Signed multipart snapshots

Split ciphertext, verify and reassemble archives, and publish completed signed snapshots. Document the independent recovery procedure and verify the non-root AMD64 runtime. The published commit passed hosted CI.

## M01-004 — Portable snapshots and recovery

Package signed snapshots in an optional TAR, verify imports and recover all or selected TAR payloads for disposable extraction. The published commit passed hosted CI.

## M01-005 — Final archive engine milestone

Stream encrypted data into version 1 parts, enforce staging and resource limits, recover abandoned staging jobs safely and synchronize signed snapshot publication. The published commit passed hosted CI.

## M02-001 — Storage providers

Define provider capabilities and transferable signed objects. Implement and verify a local reference store with independent recovery. The published commit passed hosted CI. [Storage providers](docs/storage-providers.md)

## M02-002 — Telegram storage foundation

Transfer signed objects through the optional self-hosted Bot API, record object receipts and document both cache and independent retrieval evidence. The published commit passed hosted CI. [Telegram storage](docs/telegram-storage.md)

## M02-003 — Authenticated discovery and recovery bootstrap

Publish signed catalog generations and discover them through the Telegram channel pin, a known locator or a saved package. Verify an independent checkpoint when available. Recover full or selected components after losing local transfer state. The published commit passed hosted CI. Live Telegram verification remains open. [Remote catalog](docs/remote-catalog.md)

## M02-004 — Rolling uploads and durable progress

Bound local part staging, journal attempts and readback, and release verified local parts. Verify the complete version 1 snapshot before catalog publication. Live Telegram handover, storage overhead and cache lifecycle still need verification. [Rolling uploads](docs/rolling-uploads.md)
