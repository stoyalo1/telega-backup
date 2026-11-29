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

Publish signed catalog generations and discover them through the Telegram channel pin, a known locator or a saved package. Verify an independent checkpoint when available. Recover full or selected components after losing local transfer state. The published commit passed hosted CI. M02-005 verified the explicit-locator path live. [Remote catalog](docs/remote-catalog.md)

## M02-004 — Rolling uploads and durable progress

Bound local part staging, journal attempts and readback, and release verified local parts. Verify the complete version 1 snapshot before catalog publication. The published commit passed hosted CI. [Rolling uploads](docs/rolling-uploads.md)

## M02-005 — Controlled live Telegram test

The small and full-part drills passed live upload, sequential cold verification, signed catalog discovery and full and selective recovery. The full-part trial verified a 1,900,000,000-byte encrypted part and measured staging, cache, disk and network use. [Controlled live drill](docs/telegram-live-test.md)

## M02-006 — Rolling verification and cache optimization

Evaluate verifier-specific Telegram locators and a bounded independent readback path. Verify cache isolation and lifecycle using dedicated test volumes and measured resource use. Preserve unverified parts and prior recovery points. [Verification design](docs/telegram-verification-design.md)

## M02-007 — Final remote recovery validation

The guarded outbox and two-bot workflow passed the moderate and full-part AMD64 live drills, including native verification of a 1,900,000,000-byte part and pinned catalog recovery from fresh application and API state. Guarded outbox is preferred for the self-hosted rolling profile with multipart fallback. ARM64 verification remains open. Future work can avoid the second native aggregate read only with authenticated ordered readback and durable evidence. M06 still needs authorized retention tests and a signed catalog rollover protocol. [Live evidence](docs/telegram-verification-design.md) [M06 retention and rollover plan](docs/remote-catalog.md#retention-and-rollover)

## M03-001 — Recovery planning and safe extraction

Preview signed snapshots, selected components and consistency groups. Stream authenticated version 1 objects into a private extraction job and publish a new destination after the full pipeline and archive checks succeed. Preserve the verified TAR and independent Linux recovery procedures. [Recovery design](docs/architecture.md#recovery-planning-and-safe-extraction)

## M03-002 — Authenticated file browsing and selective recovery

Browse and search authenticated archive contents. Restore chosen files or directories and required hard-link targets to a new destination, with transfer and allocation estimates. Future improvements to selective transfer can use independently authenticated segments and an encrypted index. [Selective recovery design](docs/architecture.md#browsing-and-selective-recovery)

## M03-003 — Filesystem metadata and ownership recovery

Restore approved ownership, ACLs and privileged Linux metadata through an isolated worker after authentication. Record platform limits and keep production activation and overwriting deferred. [Metadata restoration](docs/architecture.md#metadata-restoration)
