# Logging and diagnostics

Run the diagnostic command from an installed checkout.

```sh
uv run --locked telega-backup diagnostics
uv run --locked telega-backup diagnostics --json
```

Diagnostics reports the application version, Python runtime, OS, architecture and current process uptime. It inspects directory access and free space by role. Recent entries summarize up to ten timestamps and levels from the active log and its latest rotation. This keeps operator messages, local paths, job details and tracebacks out of the shareable report. The report goes to stdout and application logs go to stderr.

## Configuration

| Environment variable | Purpose | Local default |
| --- | --- | --- |
| `TELEGA_BACKUP_CONFIG` | Configuration file whose parent directory is inspected | `config/config.yaml` |
| `TELEGA_BACKUP_DATA_DIR` | Application data directory | `data` |
| `TELEGA_BACKUP_TEMP_DIR` | Staging directory | `staging` |
| `TELEGA_BACKUP_LOG_LEVEL` | DEBUG, INFO, WARNING, ERROR or CRITICAL | INFO |
| `TELEGA_BACKUP_LOG_FORMAT` | `human` or `json` log records | `human` |
| `TELEGA_BACKUP_LOG_DIR` | Optional directory for `telega-backup.log` | Console only |

File logging is opt-in. Files use owner-only permissions and rotate at 10 MiB with five backups by default. Failed file setup or writes produce a console warning and leave console logging active. The diagnostic report indicates the file logging status and the error type when available.

Console logging works with Docker's standard logging. Use `/data/logs` for optional persistent logs on the Compose data volume. [Docker walkthrough](installation.md#container-diagnostics)

## Application integration

Call `configure_logging` at process startup and use loggers under the `telega_backup` namespace. Attach `job_id` and `component` through standard logging context when useful. Reconfiguration replaces the previous application handlers. Use `collect_diagnostics` to obtain the typed report for a future dashboard.

Keep credentials, full environment or argument dumps and backup data out of log calls. Redaction is a secondary safeguard for recognizable credential fields, key blocks and values registered with `register_sensitive_value`. It applies to rendered messages, context and exceptions before the configured handlers emit them.

Each process must use its own log file when file rotation is enabled. Multiple processes can use console logging with a collector or separate log directories.
