# Security

- Do not access the production server or production data.
- Do not place real Telegram credentials, database passwords or private keys in the repository.
- Public files must use placeholders only.
- `.env`, private key, secret and credential files must be ignored and excluded from publication.
- Encryption keys must not be stored beside backups by default.
- All source and documentation changes must be reviewed for personal or private infrastructure details.
- Keep host privileges and global dependencies out of development and recovery. Exercise privileged metadata only in the authorized isolated worker with the minimum Linux capabilities for the approved policy.
- Use native age X25519 encryption and Minisign signatures for portable snapshots. Provision verification keys independently of snapshot storage and keep recovery identities on a trusted recovery machine.
- Keep signing keys and registered application secrets outside selected sources. Reject selected secret aliases and hard links, and maintain an explicit inventory of protected files.
- Stage with owner-only access and filesystem locks. Clean only marked, inactive temporary jobs with recognized entries on the staging mount. Preserve original data, unknown artifacts and completed snapshots.
- Verify integrity before atomic publication. Surface an uncertain state and preserve the visible result when the final directory synchronization fails.
- Keep privileged recovery opt-in. Start one isolated metadata worker for an explicitly approved signed index, recovery UID/GID and policy. Limit its mounts to dedicated staging and the local control socket. Keep archive keys, original data and destination paths outside the worker. Require complete archive authentication before metadata is applied, and verify required metadata before publication. [Metadata restoration](docs/architecture.md#metadata-restoration)
- Restrict the dedicated Telegram bot to its approved private channel. Grant posting rights for upload. Manual catalog pinning is the default. Grant channel edit-messages permission only when the operator opts in to automatic pinning. Protect credentials, receipts and catalog locators. Keep the Bot API listener on a private bridge and omit credential-bearing requests and local paths from logs.
- Keep the raw Bot API on its dedicated backend bridge and restrict local-path sends to the guarded encrypted outbox. Give the verifier a separate read-only bot role and separate TDLib state and file volumes. Use file-backed Docker secrets for read-only Compose services.
- Treat Telegram acknowledgement, cache verification, independent retrieval and a tested restore as separate evidence. Inspect uncertain uploads before resubmitting. Keep independently recoverable copies and prohibit automatic remote deletion.
- Keep the recovery configuration and latest accepted checkpoint in independent protected custody. Retain catalog and snapshot verification keys separately from stored snapshots, and keep credentials and private keys out of the bootstrap record. Use one authoritative journal per catalog scope. [Catalog recovery](docs/remote-catalog.md#emergency-recovery-kit)
- Release a rolling part only after independent destination readback matches the expected size and SHA-256 and the receipt is durable. Require owner-only same-mount cleanup and preserve unverified or unknown artifacts. Keep incomplete captures out of discovery and publish the rolling catalog only after the signed snapshot verifies. [Rolling reconciliation](docs/rolling-uploads.md#journal-and-reconciliation)

The [threat model](docs/threat-model.md) records the protections, trust assumptions and open risks.
