# Security

- Do not access the production server or production data.
- Do not place real Telegram credentials, database passwords or private keys in the repository.
- Public files must use placeholders only.
- `.env`, private key, secret and credential files must be ignored and excluded from publication.
- Encryption keys must not be stored beside backups by default.
- All source and documentation changes must be reviewed for personal or private infrastructure details.
- Global dependency installation and root privileges are prohibited for this project task.
- Use native age X25519 encryption and Minisign signatures for portable snapshots. Provision verification keys independently of snapshot storage and keep recovery identities on a trusted recovery machine.
- Keep signing keys and registered application secrets outside selected sources. Reject selected secret aliases and hard links, and maintain an explicit inventory of protected files.
- Stage with owner-only access and filesystem locks. Clean only marked, inactive temporary jobs with recognized entries on the staging mount. Preserve original data, unknown artifacts and completed snapshots.
- Verify integrity before atomic publication. Surface an uncertain state and preserve the visible result when the final directory synchronization fails.
- Give the dedicated Telegram bot posting rights only in its approved private channel. Protect its token, application credentials and transfer receipts. Keep the local Bot API listener on a private bridge and omit credential-bearing requests and local paths from logs.
- Treat Telegram acknowledgement, cache verification, independent retrieval and a tested restore as separate evidence. Inspect uncertain uploads before resubmitting. Keep independently recoverable copies and prohibit automatic remote deletion.

The [threat model](docs/threat-model.md) records the protections, trust assumptions and open risks.
