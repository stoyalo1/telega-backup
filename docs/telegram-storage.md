# Telegram storage

The experimental Telegram provider uses the official self-hosted Bot API in local mode. It validates the bot, the configured numeric channel ID, the private channel type and the bot's posting rights before sending documents. Use a dedicated bot and private channel for backups. The provider sends age ciphertext and the version 1 transport index and signature as documents with opaque UUID filenames. It validates the signed envelope and checks ciphertext before it sends archive bytes. [Local Bot API](https://core.telegram.org/bots/api#using-a-local-bot-api-server) [Version 1 format](backup-format.md)

## Install with Docker Compose or Dockge

The optional image installs Alpine's signed `telegram-bot-api=10.3-r1` package, built from the official server source, on a digest-pinned Alpine image. The `telegram` profile adds the server and the `telegram-cli` profile adds a one-shot application container. The server runs as UID/GID 10001, binds HTTP to its internal bridge address and uses a separate bridge for outbound Telegram access. Compose leaves the API port unpublished and mounts only the dedicated document volume into the application, read-only. The server's working state, auxiliary files and HTTP temporary directory stay outside the application container. [Official server](https://github.com/tdlib/telegram-bot-api) [Alpine package](https://pkgs.alpinelinux.org/package/edge/testing/x86_64/telegram-bot-api)

Register a new dedicated bot through BotFather. Get application credentials from Telegram's developer portal. Add the bot as an administrator with posting rights in the approved private channel. Keep the channel's numeric ID in private stack configuration. Provision the API ID, API hash and bot token as three separate files readable by the deployment UID/GID. Keep the files private and outside build inputs and Git. The application receives only the bot token file. [Bot registration](https://core.telegram.org/bots/features#botfather) [Telegram application credentials](https://core.telegram.org/api/obtaining_api_id)

| Stack setting | Purpose |
| --- | --- |
| `TELEGRAM_API_ID_FILE`, `TELEGRAM_API_HASH_FILE`, `TELEGRAM_BOT_TOKEN_FILE` | Host paths for the Compose secrets. Defaults are private files under `.secrets/`. |
| `TELEGA_TELEGRAM_CHAT_ID` | Approved private channel ID. Supply a numeric ID. |
| `TELEGRAM_BOT_API_WORK_DIR`, `TELEGRAM_BOT_API_FILES_DIR`, `TELEGRAM_BOT_API_TEMP_DIR` | Absolute server paths for working state, auxiliary files and HTTP spooling. Use separate directories. |
| `TELEGRAM_BOT_API_WORK_VOLUME`, `TELEGRAM_BOT_API_FILES_VOLUME`, `TELEGRAM_BOT_API_TEMP_VOLUME`, `TELEGRAM_BOT_API_DOCUMENTS_VOLUME` | Named volume overrides. Use separately provisioned, quota-managed storage where needed. |
| `TELEGA_TELEGRAM_TIMEOUT` | HTTP socket deadline in seconds. Defaults to 900. Allow time for Telegram to acknowledge the largest document. |

Run from the source checkout or Dockge stack directory after provisioning. Use Docker Compose 2.33.1 or newer for the explicit egress gateway selection. [Compose gateway priority](https://docs.docker.com/reference/compose-file/container-spec/#gw_priority)

```sh
docker compose --profile telegram --profile telegram-cli config --quiet
docker compose --profile telegram --profile telegram-cli build telegram-bot-api telega-backup-telegram
docker compose --profile telegram up -d telegram-bot-api
docker compose --profile telegram-cli run --rm telega-backup-telegram --check
```

Keep the complete Git checkout in Dockge's stack directory and use the profile commands from that directory. The application and server use separate process and filesystem contexts. The shared document mount uses the same numeric owner so private files remain readable. Telegram requires the bot token in the HTTP route and may return it in a local path. Leave server access logging disabled and omit raw requests and paths from troubleshooting output. Application errors omit remote descriptions and credentials.

If moving a bot from Telegram's hosted API, follow the official `logOut` procedure before using the local API. Cloud re-login is restricted for 10 minutes after logout. For a local-to-local move, quiesce transfers and follow the official server migration procedure. Check the `close` and webhook rules before moving a bot that uses webhooks. The operator owns any logout, shutdown or migration of an existing bot. [Official migration notes](https://github.com/tdlib/telegram-bot-api#moving-a-bot-to-a-local-server) [Bot API lifecycle methods](https://core.telegram.org/bots/api#logout)

## Transfer and storage

Use the Python provider interface with an existing signed snapshot. Save the receipt in private storage as soon as publication returns.

```python
import json
import os

from telega_backup.snapshot_transfer import upload_snapshot
from telega_backup.telegram_storage import TelegramStorageProvider

provider = TelegramStorageProvider.from_environment(os.environ)
index = upload_snapshot(provider, snapshot_directory, trusted_keys=[verification_key])
receipt = provider.snapshot_receipt(index.identity)
os.umask(0o077)
with private_receipt_path.open("x", encoding="utf-8") as output:
    json.dump(receipt.to_dict(), output)
```

The provider accepts the standard 1,900,000,000-byte parts and caps individual documents at 2,000,000,000 bytes, with a configurable lower limit. Upload uses a bounded HTTP multipart stream. A private, stable source part is verified in place. Other input is staged and checked one object at a time using the existing storage manager. This avoids granting the Bot API read access to application captures, which local-path uploads would require. The send pipeline is reusable for future rolling uploads. [Telegram file sending](https://core.telegram.org/bots/api#sending-files)

The input stream and synchronous network writes apply backpressure. The storage manager limits concurrent jobs, checks the application staging reserve and caps managed scratch usage. The adapter checks the document volume's available blocks before API operations that can create a document. Allow Bot API HTTP temporary space for at least one maximum-size document per admitted upload plus overhead. Budget the downloaded document cache separately. Its total can grow across snapshots, and the Bot API and TDLib own its lifecycle. Assign filesystem quotas or capacity limits to those volumes and monitor free space on the API server. The application never cleans Telegram files or state.

The launcher maps the current bot's documents directory to the dedicated read-only cache visible to the app. The adapter accepts only a single regular document filename below the expected server path, rejects links and mount substitutions, and checks object size and SHA-256. If the server reports a path outside that document cache, the transfer stays unverified.

Only a definite rejection, such as a validated rate-limit response, can safely replay a document request. The retry budget also covers connections that fail before sending. A timeout, disconnect, unexpected response or server failure after sending can leave an upload without a usable receipt. Treat that as uncertain and inspect the approved channel before resubmitting. Aborted batches can leave remote documents. Collect acknowledgements as they occur with `record_receipt` or inspect them in the active provider instance. An independently verified snapshot requires every signed object.

## Verification evidence

| Evidence | What it establishes |
| --- | --- |
| Upload acknowledged | Telegram returned validated document and message identifiers. |
| Cached bytes verified | The uploader's API cache supplied bytes matching the signed size and SHA-256. A completed upload receipt can still be remotely unverified. |
| Independently retrieved bytes verified | An operator-confirmed fresh API instance fetched the object into a separate, initially empty document cache. The retrieved bytes matched the signed record. |
| Snapshot remotely verified | The independent run verified the signature, encrypted manifest, every required object and every signed aggregate. |
| Restore tested | A separate recovery run decrypted, decompressed and extracted the data and compared it with a known fixture. Record this result separately. |

Cold verification uses a separately authorized test bot and channel. Save the upload receipt and separately trusted public key, quiesce transfers, and stop or migrate the old API instance according to the official procedure. Use the same test bot on one server at a time. Start the fresh instance with separate empty working, files, HTTP temporary and document volumes. Use a distinct Compose project name for separately allocated networks and volumes. The launcher assigns a cache identity on first use. Do not copy or seed old cache or state volumes.

Load the saved receipt with `TelegramSnapshotReceipt.from_dict` on the fresh app instance. Pass it to `TelegramStorageProvider.from_environment(..., receipts=(receipt,))`, then call `verify_from_cold_server(receipt.identity, trusted_keys=[verification_key], fresh_server_confirmed=True)` only after confirming independent fresh state. The adapter checks a different cache identity and an initially empty document cache. It returns the snapshot identity, old and new cache IDs, verification time and verified object records. Retain this evidence and the operator's fresh-volume record privately. A shared, reused or unverified API instance leaves the snapshot remotely unverified. The API exposes no cryptographic proof of cache provenance. [Server migration guidance](https://github.com/tdlib/telegram-bot-api#moving-a-bot-from-one-local-server-to-another)

## Catalog and retention

The Bot API exposes incoming updates for a limited period and does not provide a full channel history listing. The provider discovers only snapshots already known to the session or loaded from retained receipts. Keep the receipt, independently trusted public key, expected snapshot identity, bot access information and recovery identity in separate protected custody. The `file_id` works with the recorded bot and can download the document. The `file_unique_id` helps compare identity and cannot download a document. A different bot needs its own usable file IDs. [Bot API file identifiers](https://core.telegram.org/bots/api#sending-files) [Updates](https://core.telegram.org/bots/api#getting-updates)

After local state loss, a retained receipt can locate the original signed envelope and parts. Its references are a bootstrap aid. The signed catalog must independently bind Telegram message and file identifiers to authenticated snapshot identities, sizes and hashes and carry trusted checkpoint evidence for freshness. An upload with no acknowledgement may need manual reconciliation and can leave an orphan. The Bot API restricts deletion by age and permissions. Automatic deletion remains prohibited. [Catalog design](storage-providers.md#proposed-remote-catalog) [Telegram deletion limits](https://core.telegram.org/bots/api#deletemessage)
