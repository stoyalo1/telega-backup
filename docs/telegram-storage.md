# Telegram storage

The experimental Telegram provider uses the official self-hosted Bot API in local mode. It validates the bot, the configured numeric channel ID, the private channel type and the bot's posting rights before sending documents. Use a dedicated bot and private channel for backups. The provider sends age ciphertext and the version 1 transport index and signature as documents with opaque UUID filenames. It validates the signed envelope and checks ciphertext before it sends archive bytes. [Local Bot API](https://core.telegram.org/bots/api#using-a-local-bot-api-server) [Version 1 format](backup-format.md)

## Install with Docker Compose or Dockge

The optional image installs Alpine's signed `telegram-bot-api=10.3-r1` package, built from the official server source, on a digest-pinned Alpine image. The `telegram` profile adds the server and the `telegram-cli` profile adds a one-shot application container. The server runs as UID/GID 10001, binds HTTP to its internal bridge address and uses a separate bridge for outbound Telegram access. Compose leaves the API port unpublished. The Bot API keeps TDLib temporary and finalized downloads on the same files mount so TDLib can rename them. The application mounts only the `documents` subdirectory, read-only. [Official server](https://github.com/tdlib/telegram-bot-api) [Alpine package](https://pkgs.alpinelinux.org/package/edge/testing/x86_64/telegram-bot-api) [TDLib download finalization](https://github.com/tdlib/td/blob/bc9c263e2bfee06aaab41e82db51a103376030bc/td/telegram/files/FileLoaderUtils.cpp#L117-L130)

Register a new dedicated bot through BotFather. Get application credentials from Telegram's developer portal. Add the bot as an administrator with posting rights in the approved private channel. Use [`.env.example`](../.env.example) to create a private `.env` in the Compose or Dockge stack. By default, put the API ID, API hash and bot token in separate protected files readable by UID 10001 or its deployment group. Use mode 0600 for owner access or 0640 for dedicated group read access. Compose mounts them as Docker secrets. The application receives only the bot token secret. Keep credential files outside build inputs and Git. [Bot registration](https://core.telegram.org/bots/features#botfather) [Telegram application credentials](https://core.telegram.org/api/obtaining_api_id)

| Stack setting | Purpose |
| --- | --- |
| `TELEGRAM_API_ID_FILE`, `TELEGRAM_API_HASH_FILE`, `TELEGRAM_BOT_TOKEN_FILE` | Host paths for the Compose secrets. Defaults are private files under `.secrets/`. |
| `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`, `TELEGRAM_BOT_TOKEN` | Direct process settings. For the Compose or Dockge stack, supply these values through the corresponding Docker secrets. |
| `TELEGRAM_CHAT_ID` or `TELEGRAM_CHAT_ID_FILE` | Approved private channel's negative numeric ID, or a protected file in the application's read-only `/config` mount. |
| `TELEGRAM_BOT_API_WORK_DIR`, `TELEGRAM_BOT_API_FILES_DIR`, `TELEGRAM_BOT_API_TEMP_DIR` | Absolute server paths for working state, auxiliary files and HTTP spooling. Use separate directories. |
| `TELEGRAM_BOT_API_WORK_VOLUME`, `TELEGRAM_BOT_API_FILES_VOLUME`, `TELEGRAM_BOT_API_TEMP_VOLUME` | Named volume overrides for working state, TDLib files including downloaded documents, and HTTP spooling. |
| `TELEGA_TELEGRAM_TIMEOUT` | HTTP socket deadline in seconds. Defaults to 900. Allow time for Telegram to acknowledge the largest document. |

Compose uses the shell environment ahead of `.env` for interpolation. The stack uses file-backed Docker secrets so the services can run with read-only root filesystems. If a secret manager supplies direct process values, provision them into the protected `_FILE` paths before invoking Compose and clear the exported credential values from that shell. Compose passes only secret files under `/run/secrets`. The stack rejects nonempty direct credential definitions. For direct use of the API launcher without Compose, a credential may come from either its mounted file or its process variable. The launcher rejects competing sources. Use `config --quiet` for validation with private settings. [Compose interpolation](https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/) [Compose secrets](https://docs.docker.com/reference/compose-file/secrets/)

The application loads one channel ID source and one token source. It accepts the existing `TELEGA_TELEGRAM_CHAT_ID` and `TELEGA_TELEGRAM_TOKEN_FILE` names for legacy configurations. If both a standard name and its alias are set, their values must agree. Supplying a value and a file for the same setting is rejected. A selected file is validated before use. Direct library callers can use the validated `TelegramAPISettings` type with credentials supplied by a protected source. Future settings editors can validate through this interface while keeping secret values out of stored settings and rendered diagnostics.

Run from the source checkout or Dockge stack directory after provisioning. Use Docker Engine and Compose with named-volume subpath support. Compose 2.33.1 or newer is needed for explicit egress gateway selection. Initialize the cache subdirectory before starting a client. [Volume subpaths](https://docs.docker.com/engine/storage/volumes/#mount-a-volume-subdirectory) [Compose gateway priority](https://docs.docker.com/reference/compose-file/services/#gw_priority)

```sh
docker compose --profile telegram --profile telegram-cli config --quiet
docker compose --profile telegram --profile telegram-cli build telegram-bot-api telega-backup-telegram
docker compose --profile telegram run --rm --no-deps telegram-bot-api prepare-cache
docker compose --profile telegram up -d telegram-bot-api
docker compose --profile telegram-cli run --rm telega-backup-telegram --check
```

Keep the complete Git checkout in Dockge's stack directory and use the profile commands from that directory. The document mount uses the same numeric owner so private files remain readable. Telegram requires the bot token in the HTTP route and may return it in a local path. Leave server access logging disabled. Use the method, HTTP status and sanitized description from application errors.

For an older stack with a separate document mount, stop the existing services and preserve the old files and document volumes. The new default files volume has a `_telegram-files-v2` suffix. If you set `TELEGRAM_BOT_API_FILES_VOLUME` explicitly, select a fresh volume for the new layout. The new files volume includes both temporary downloads and the document cache, so budget its capacity for both.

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

The provider accepts the standard 1,900,000,000-byte parts and caps individual documents at 2,000,000,000 bytes, with a configurable lower limit. Upload uses a bounded HTTP multipart stream. A private, stable source part is verified in place. Other input is staged and checked one object at a time using the existing storage manager. The Bot API process receives only the HTTP stream. [Telegram file sending](https://core.telegram.org/bots/api#sending-files)

The input stream and synchronous network writes apply backpressure. The storage manager limits concurrent jobs, checks the application staging reserve and caps managed scratch usage. The adapter checks available blocks on the files volume before API operations that can create documents. Allow Bot API HTTP temporary space for at least one maximum-size document per admitted upload plus overhead. The document cache can grow across snapshots, and the Bot API and TDLib own its lifecycle. Assign filesystem quotas or capacity limits to the server volumes and monitor free space. The application never cleans Telegram files or state.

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

Cold verification uses a separately authorized test bot and channel. Save the upload receipt and separately trusted public key, quiesce transfers, and stop or migrate the old API instance according to the official procedure. Use the same test bot on one server at a time. Use a distinct Compose project with fresh working, files and HTTP spool volumes. The launcher initializes an empty document subdirectory and assigns its cache identity on first use. Keep uploader state and caches out of the cold instance.

Load the saved receipt with `TelegramSnapshotReceipt.from_dict` on the fresh app instance. Pass it to `TelegramStorageProvider.from_environment(..., receipts=(receipt,))`, then call `verify_from_cold_server(receipt.identity, trusted_keys=[verification_key], fresh_server_confirmed=True)` only after confirming independent fresh state. The adapter checks a different cache identity and an initially empty document cache. It returns the snapshot identity, old and new cache IDs, verification time and verified object records. Retain this evidence and the operator's fresh-volume record privately. A shared, reused or unverified API instance leaves the snapshot remotely unverified. The API exposes no cryptographic proof of cache provenance. [Server migration guidance](https://github.com/tdlib/telegram-bot-api#moving-a-bot-from-one-local-server-to-another)

## Rolling uploads

Opt into in-capture verification by opening `tdlib_telegram_verifier` from `telega_backup.telegram_verifier` and passing it as `verifier` to `telegram_rolling_upload`. Provision a separate bot for the same approved private channel. Give the verifier fresh, owner-only `state` and `files` directories and only the verifier's protected credentials. Its `credentials` directory supplies `telegram-api-id` and `telegram-api-hash`. Build its typed settings with its own bot token and the approved channel ID. The verifier configuration uses the common settings validator and connects directly through TDLib. Set `maximum_cache_bytes` to accommodate one admitted part plus filesystem overhead. Close the verifier session before reusing its bot in another instance.

The optional runtime supplies the pinned native library and runs unprivileged. Build it from the repository root.

```sh
docker build -f docker/telegram-verifier/Dockerfile -t telega-verifier:local .
```

The rolling target journals verifier evidence before releasing scratch and application parts. It publishes a signed catalog using the original uploader's version 1 references after the complete snapshot verifies. Keep the recovery identity separate. [Verifier design and live evidence](telegram-verification-design.md)

For the established sequential handover workflow, use these steps.

1. Open `telegram_rolling_upload(provider, draft.identity)` and pass the target to `capture_rolling_snapshot`. Register any credential files that could alias selected data through `secret_paths`. A sealed result records the acknowledgements and retains the ciphertext parts.
2. Quiesce the uploader and use the documented sequential Bot API migration procedure for the same dedicated test bot. Establish fresh server state and a distinct, initially empty document cache. Open `telegram_rolling_readback` against that instance. Confirm separate state only after checking how the service and volumes were provisioned. The app checks the cache identity and retrieves every required object before whole-snapshot verification. [Official local-to-local migration](https://github.com/tdlib/telegram-bot-api#moving-a-bot-from-one-local-server-to-another)
3. Call `finish_rolling_snapshot` with the cold target and independently trusted snapshot public keys. Use that verified session and its provider to call `publish_rolling_telegram_catalog` with the authoritative catalog writer. Retain the resulting checkpoint independently. [Catalog bootstrap](remote-catalog.md#emergency-recovery-kit)

The upload cache cannot authorize cleanup. Until a sequential cold verification run is available, all unverified application parts count against the rolling limits. A larger capture may need more retained staging. If the window fills, the app stops that capture and keeps existing evidence. The interrupted TAR and age streams require a new snapshot identity. [Rolling limits and reconciliation](rolling-uploads.md)

Budget the application window, managed staging overhead and durable journal separately from the Bot API volumes. HTTP temporary space can reach roughly one full document per active upload plus protocol and server overhead. The upload document cache can accumulate the sent objects. The cold instance can accumulate another full set of downloaded objects plus catalog history and working state. During a handover, both sets of volumes may still occupy storage. Reserve space for each volume and monitor quotas and free space. The small and full-part drills measured application staging, document caches and HTTP spools. The full-part upload spool reached approximately one full document. [Controlled live drill](telegram-live-test.md)

The documented Bot API offers local document paths and server migration. TDLib's cache maintenance interface is a separate API. Keep the Bot API cache read-only in the application and manage volume lifecycle with a dedicated operator. Quiesce the service before assessing an isolated retired volume, preserve the working state required by the supported migration and retain independent verified copies before retiring disposable storage. Avoid ad hoc file removal inside running Bot API or TDLib state. Remote message deletion is outside the workflow. [Local Bot API capabilities](https://core.telegram.org/bots/api#using-a-local-bot-api-server) [TDLib storage interface](https://core.telegram.org/tdlib/docs/classtd_1_1td__api_1_1optimize_storage.html)

Live verification needs approved outbound access and a dedicated authorized test bot and channel. Measure the application staging and each Bot API volume separately during upload and sequential retrieval. Confirm byte-level recovery from the signed catalog after discarding local application state. [Catalog live verification](remote-catalog.md#verification-still-required)

The controlled drill provisions separate server volumes, verifies the upload-to-recovery lifecycle and reports sampled allocated peaks. Use a dedicated bot and private channel after owner authorization. [Controlled live drill](telegram-live-test.md) [Verification design](telegram-verification-design.md)

## Catalog discovery and retention

Use the signed remote catalog to discover and recover snapshots from a fresh application instance. The approved channel's pin is retrieved through `getChat`. Pinning is manual by default. To opt in to automatic pinning, explicitly grant edit-messages permission in that channel and use `pin=True`. A saved catalog package or approved explicit locator supports recovery when the pin is missing or unrelated. Direct receipt-based operations remain available. [Catalog publication and bootstrap](remote-catalog.md) [Bot API getChat](https://core.telegram.org/bots/api#getchat)

The `file_id` is specific to the issuing bot. The `file_unique_id` serves as a comparison value. If the bot is unavailable, use authorized access to the private channel or a separately retained copy and verify the original signed objects offline. Interrupted uploads can leave orphan documents. The application preserves these documents and all prior catalog generations. The small live drill verified cold retrieval and explicit-reference discovery after loss of application state. [Recovery without the original bot](remote-catalog.md#recovery-without-the-original-bot) [Telegram file identifiers](https://core.telegram.org/bots/api#sending-files)
