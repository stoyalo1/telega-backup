# Telegram storage

The experimental Telegram provider uses the official self-hosted Bot API in local mode. It validates the bot, the configured numeric channel ID, the private channel type and the bot's posting rights before sending documents. Use a dedicated bot and private channel for backups. The provider sends age ciphertext and the version 1 transport index and signature as documents with opaque UUID filenames. It validates the signed envelope and checks ciphertext before it sends archive bytes. [Local Bot API](https://core.telegram.org/bots/api#using-a-local-bot-api-server) [Version 1 format](backup-format.md)

## Install with Docker Compose or Dockge

The optional image installs Alpine's signed `telegram-bot-api=10.3-r1` package, built from the official server source, on a digest-pinned Alpine image. The `telegram` profile starts the server and its request guard. The `telegram-cli` profile adds a one-shot application container, and `telegram-rolling` adds the native TDLib verifier runtime. The guard is the sole client of the Bot API on a separate backend bridge. The server binds HTTP to the backend address and reaches Telegram through its egress bridge. All three profiles leave API ports unpublished and run as UID/GID 10001. The Bot API keeps temporary and finalized downloads on one files mount. Client containers mount the `documents` subdirectory read-only for recovery. [Official server](https://github.com/tdlib/telegram-bot-api) [Alpine package](https://pkgs.alpinelinux.org/package/edge/testing/x86_64/telegram-bot-api) [TDLib download finalization](https://github.com/tdlib/td/blob/bc9c263e2bfee06aaab41e82db51a103376030bc/td/telegram/files/FileLoaderUtils.cpp#L117-L130)

Register dedicated bots through BotFather and get application credentials from Telegram's developer portal. Give the uploader posting rights in the approved private channel. Give the distinct verifier membership with only the permissions needed to read messages. Use the example to create a private `.env` for Compose or Dockge. Put the API ID, API hash and each bot token in separate protected files readable by UID 10001 or its deployment group. Use mode 0600 for owner access or 0640 for dedicated group read access. Compose mounts them as Docker secrets. Only the rolling container receives the verifier token. Keep credential files outside build inputs and Git. [Configuration example](../.env.example) [Bot registration](https://core.telegram.org/bots/features#botfather) [Telegram application credentials](https://core.telegram.org/api/obtaining_api_id)

| Stack setting | Purpose |
| --- | --- |
| `TELEGRAM_API_ID_FILE`, `TELEGRAM_API_HASH_FILE`, `TELEGRAM_BOT_TOKEN_FILE`, `TELEGRAM_VERIFIER_BOT_TOKEN_FILE` | Host paths for the Compose secrets. Defaults are private files under `.secrets/`. |
| `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_VERIFIER_BOT_TOKEN` | Direct process settings. Use the corresponding file-backed Docker secrets with Compose or Dockge. |
| `TELEGRAM_CHAT_ID` or `TELEGRAM_CHAT_ID_FILE` | Approved private channel's negative numeric ID, or a protected file in the application's read-only `/config` mount. |
| `TELEGRAM_BOT_API_WORK_DIR`, `TELEGRAM_BOT_API_FILES_DIR`, `TELEGRAM_BOT_API_TEMP_DIR` | Absolute server paths for working state, auxiliary files and HTTP spooling. Use separate directories. |
| `TELEGRAM_BOT_API_WORK_VOLUME`, `TELEGRAM_BOT_API_FILES_VOLUME`, `TELEGRAM_BOT_API_TEMP_VOLUME` | Named volume overrides for working state, TDLib files including downloaded documents, and HTTP spooling. |
| `TELEGA_TELEGRAM_TIMEOUT` | HTTP socket deadline in seconds. Defaults to 900. Allow time for Telegram to acknowledge the largest document. |
| `TELEGA_TELEGRAM_UPLOAD_MODE` | `multipart` by default. Set `outbox` to enable guarded local-path uploads for rolling ciphertext parts. |
| `TELEGA_ROLLING_PART_BYTES`, `TELEGA_ROLLING_MAX_PARTS`, `TELEGA_ROLLING_STAGING_BYTES` | Encrypted part cap, concurrent part window and optional byte cap for that window. Defaults are 1,900,000,000 bytes, three parts and their product. |
| `TELEGA_VERIFIER_CACHE_BYTES`, `TELEGA_ROLLING_MINIMUM_FREE_BYTES` | Download cache budget and disk reserve. Defaults are one full part plus 8 MiB of headroom and the greater of 5 GiB or 5% of filesystem capacity. |
| `TELEGA_VERIFIER_STATE_VOLUME`, `TELEGA_VERIFIER_FILES_VOLUME` | Overrides to provision a fresh pair of private native verifier volumes for a new process. |
| `TELEGA_TELEGRAM_ALLOW_PIN` | Keep at `0` for manual pinning. Explicitly set `1` with approved channel edit rights to allow the application to pin a catalog. |

Compose uses shell variables ahead of `.env` for interpolation. Keep `.env` to protected file paths and nonsecret settings. The tested local Compose 5.1.4 runtime rejected environment-backed secret injection with read-only containers. File-backed Docker secrets work with this boundary and keep credential values out of container environment inspection. If a secret manager supplies environment values, provision the protected `_FILE` paths before invoking Compose and clear those values from the launching shell. Compose rejects nonempty direct credential definitions. Direct processes support token values or protected files and reject competing definitions. Use `config --quiet` for validation with private settings. [Compose interpolation](https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/) [Compose secrets](https://docs.docker.com/reference/compose-file/secrets/)

The application loads one channel ID source and one token source. It accepts the existing `TELEGA_TELEGRAM_CHAT_ID` and `TELEGA_TELEGRAM_TOKEN_FILE` names for legacy configurations. If both a standard name and its alias are set, their values must agree. Supplying a value and a file for the same setting is rejected. A selected file is validated before use. Direct library callers can use the validated `TelegramAPISettings` type with credentials supplied by a protected source. Future settings editors can validate through this interface while keeping secret values out of stored settings and rendered diagnostics.

Run from the source checkout or Dockge stack directory after provisioning. Use Docker Engine and Compose with named-volume subpath support. Compose 2.33.1 or newer is needed for explicit egress gateway selection. Initialize the cache subdirectory before starting a client. [Volume subpaths](https://docs.docker.com/engine/storage/volumes/#mount-a-volume-subdirectory) [Compose gateway priority](https://docs.docker.com/reference/compose-file/services/#gw_priority)

```sh
docker compose --profile telegram --profile telegram-cli config --quiet
docker compose --profile telegram build telegram-bot-api telegram-gateway
docker compose --profile telegram run --rm --no-deps telegram-bot-api prepare-cache
docker compose --profile telegram up -d telegram-gateway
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

The provider accepts the standard 1,900,000,000-byte parts and caps individual documents at 2,000,000,000 bytes, with a configurable lower limit. The regular provider uses a bounded HTTP multipart stream. The guard permits one canonical file field for the configured destination, validates and regenerates its framing, and streams it without a second application spool. A private, stable source part is verified in place. Other input is staged and checked one object at a time. [Telegram file sending](https://core.telegram.org/bots/api#sending-files)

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

The `telegram-rolling` profile supplies the pinned TDLib library, a private staging mount and separate owner-only verifier state and files. Run a private Python capture script from the read-only `/config` mount. Provision synthetic source data separately, keep signing keys outside the source roots, and keep the age recovery identity on the recovery system.

```sh
docker compose --profile telegram --profile telegram-rolling config --quiet
docker compose --profile telegram --profile telegram-rolling build telega-backup-rolling
docker compose --profile telegram --profile telegram-rolling run --rm \
    --entrypoint python3 telega-backup-rolling /config/capture.py
```

In the script, load `TelegramRollingSettings.from_environment(os.environ)` from `telega_backup.telegram_deployment`. Construct a `StorageManager` from `settings.storage` and pass it to `settings.provider(storage)`. Open `settings.open_verifier()` and pass the verifier to `telegram_rolling_upload(provider, draft.identity, verifier=verifier)`. Call `capture_rolling_snapshot` with `Path("/staging/workspace")`, `storage`, `settings.rolling`, the public encryption recipients and the signing keys. Register protected files in `secret_paths` if they could alias selected data. Pass the same target and storage manager to `publish_rolling_telegram_catalog` and retain the accepted checkpoint independently. The deployment settings type validates inputs without a Telegram connection and redacts credential values from its representation. [Rolling capture interface](rolling-uploads.md) [Catalog bootstrap](remote-catalog.md#emergency-recovery-kit)

The verifier uses its own bot's reference to retrieve the acknowledged channel message and check the ciphertext. It releases the TDLib cache file through `deleteFile` after the application synchronizes the verification receipt, then the application releases its verified part. Use initially empty verifier state and files for each new process. Close the previous session, provision a fresh pair of volumes and preserve interrupted state for review. This cache limit covers document bytes and TDLib file artifacts. Budget database state and retained journals separately. [Verifier design and live evidence](telegram-verification-design.md) [TDLib file release](https://core.telegram.org/tdlib/docs/classtd_1_1td__api_1_1delete_file.html)

### Guarded local-path uploads

Prefer guarded outbox uploads for the self-hosted rolling profile with an isolated gateway and same-filesystem outbox. The configuration defaults to multipart, which remains the fallback for other deployment layouts and transfers.

Set `TELEGA_TELEGRAM_UPLOAD_MODE=outbox` to send managed rolling parts without HTTP file spooling. The request carries opaque snapshot, job, attempt and object IDs. The guard checks the private, active upload intent and the exact part size, digest, ownership and inode. It creates one read-only-to-the-API alias on the same filesystem. The API sees only the outbox volume subdirectory. The guard generates the sole local file path and denies caller-supplied paths. The application cannot open the outbox mount or the backend listener. Keep credentials, sources and unrelated application data on separate mounts. Envelope and catalog objects use guarded multipart, as do rolling captures with application-side payload throttling. [Local Bot API](https://core.telegram.org/bots/api#using-a-local-bot-api-server)

An ambiguous response preserves the source part and the outbox alias and blocks further outbox sends. Quiesce both roles before examining the private transfer journal and outbox. Reconcile against the exact approved message and independently verify its bytes. Preserve the original staged file and ambiguous evidence during review. See the rolling reconciliation procedure before returning the outbox to service. [Rolling reconciliation](rolling-uploads.md#journal-and-reconciliation)

### Sequential handover

For the established sequential handover workflow, use these steps.

1. Open `telegram_rolling_upload(provider, draft.identity)` and pass the target to `capture_rolling_snapshot`. Register any credential files that could alias selected data through `secret_paths`. A sealed result records the acknowledgements and retains the ciphertext parts.
2. Quiesce the uploader and use the documented sequential Bot API migration procedure for the same dedicated test bot. Establish fresh server state and a distinct, initially empty document cache. Open `telegram_rolling_readback` against that instance. Confirm separate state only after checking how the service and volumes were provisioned. The app checks the cache identity and retrieves every required object before whole-snapshot verification. [Official local-to-local migration](https://github.com/tdlib/telegram-bot-api#moving-a-bot-from-one-local-server-to-another)
3. Call `finish_rolling_snapshot` with the cold target and independently trusted snapshot public keys. Use that verified session and its provider to call `publish_rolling_telegram_catalog` with the authoritative catalog writer. Retain the resulting checkpoint independently. [Catalog bootstrap](remote-catalog.md#emergency-recovery-kit)

The upload cache cannot authorize cleanup. Until a sequential cold verification run is available, all unverified application parts count against the rolling limits. A larger capture may need more retained staging. If the window fills, the app stops that capture and keeps existing evidence. The interrupted TAR and age streams require a new snapshot identity. [Rolling limits and reconciliation](rolling-uploads.md)

Budget the application window, staging overhead and durable journal separately from each Bot API volume. Count the outbox alias once for physical capacity because it shares an inode with the staged part. Multipart temporary space can reach roughly one full document per upload plus overhead. A fresh recovery cache can grow to the full set of downloaded objects plus catalog history and working state. During a handover both sets of volumes may still occupy storage. Assign filesystem limits to the service volumes and monitor free space. [Controlled live drill](telegram-live-test.md)

The documented Bot API offers local document paths and server migration. TDLib's cache maintenance interface is a separate API. Keep the Bot API cache read-only in the application and manage volume lifecycle with a dedicated operator. Quiesce the service before assessing an isolated retired volume, preserve the working state required by the supported migration and retain independent verified copies before retiring disposable storage. Avoid ad hoc file removal inside running Bot API or TDLib state. Remote message deletion is outside the workflow. [Local Bot API capabilities](https://core.telegram.org/bots/api#using-a-local-bot-api-server) [TDLib storage interface](https://core.telegram.org/tdlib/docs/classtd_1_1td__api_1_1optimize_storage.html)

Live verification needs approved outbound access and dedicated authorized test bots and channel. Measure application staging and API and verifier volumes separately during upload, then confirm byte-level recovery from the signed catalog using fresh application and API state. [Catalog live verification](remote-catalog.md#live-verification)

The controlled drill provisions separate server volumes, verifies the upload-to-recovery lifecycle and reports sampled allocated peaks. Use a dedicated bot and private channel after owner authorization. [Controlled live drill](telegram-live-test.md) [Verification design](telegram-verification-design.md)

## Catalog discovery and retention

Use the signed remote catalog to discover and recover snapshots from a fresh application instance. The approved channel's pin is retrieved through `getChat`. Pinning is manual by default. Automatic pinning requires approved edit-messages permission, `TELEGA_TELEGRAM_ALLOW_PIN=1` and `pin=True`. A saved catalog package or approved explicit locator supports recovery when the pin is missing or unrelated. Direct receipt-based operations remain available. [Catalog publication and bootstrap](remote-catalog.md) [Bot API getChat](https://core.telegram.org/bots/api#getchat)

The `file_id` is specific to the issuing bot. The `file_unique_id` serves as a comparison value. If the bot is unavailable, use authorized access to the private channel or a separately retained copy and verify the original signed objects offline. Interrupted uploads can leave orphan documents. The application preserves them along with prior catalog generations. [Recovery without the original bot](remote-catalog.md#recovery-without-the-original-bot) [Retention and rollover plan](remote-catalog.md#retention-and-rollover) [Telegram file identifiers](https://core.telegram.org/bots/api#sending-files)
