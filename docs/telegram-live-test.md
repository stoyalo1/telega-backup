# Controlled live Telegram drill

The M02-005 harness exercises a dedicated test bot and private channel. The owner authorizes each live run. Run the small case first. The offline check reads the Compose configuration without starting services or reading credentials.

```sh
.venv/bin/python scripts/telegram_live.py check
```

## Owner setup

1. Create a dedicated test bot with BotFather using `/newbot`. Use a bot with no webhook, no previous Bot API sessions and no other test or production jobs. Create a private channel with no public username. Add the bot as a channel administrator with posting permission. Explicit-reference discovery is the default. Add edit-messages permission only for a separate test that uses `--pin`. Use a fresh channel if an earlier catalog is already pinned. [BotFather](https://core.telegram.org/bots/features#botfather) [Channel pin permission](https://core.telegram.org/bots/api#pinchatmessage)
2. Create or obtain the Telegram application API ID and API hash for this authorized test. Keep these values and the bot token on the test machine. If the bot already used the hosted Bot API, complete the documented logout before attempting a local session or provision a fresh dedicated test bot. [Telegram application credentials](https://core.telegram.org/api/obtaining_api_id) [Starting a local Bot API session](https://github.com/tdlib/telegram-bot-api#moving-a-bot-to-a-local-server)
3. Copy a message link from a harmless test post in the private channel. A link of the form `https://t.me/c/<channel>/<message>` supplies the positive internal channel number. Add 1,000,000,000,000 to that number and negate the sum to obtain the Bot API channel ID. Save the result through the prompt below. [Private message links](https://core.telegram.org/api/links#message-links) [Bot API channel IDs](https://core.telegram.org/api/bots/ids#supergroupchannel-ids)

Use Bash on the test machine. Replace the prompts with the values from the steps above. The inputs are read silently and written to owner-only files.

```bash
umask 077
telega_live_inputs=$(mktemp -d "$HOME/.telega-live-inputs.XXXXXXXX")
telega_live_reports=$(mktemp -d "$HOME/.telega-live-reports.XXXXXXXX")
(
    set +x
    set -euo pipefail
    set -o noclobber
    for input_name in api-id api-hash bot-token chat-id; do
        IFS= read -r -s -p "$input_name " input_value
        printf '\n' >&2
        printf '%s\n' "$input_value" > "$telega_live_inputs/$input_name"
        unset input_value
    done
)
```

Keep both directories outside the checkout with mode 0700 and the input files at mode 0600. The runner transfers validated files to isolated owner-only Docker volumes through standard input. The API receives the application ID, hash and bot token. The clients receive the bot token and channel ID. Credentials stay out of arguments, logs, image inputs and reports. Use a trusted local Docker context over a Unix socket.

Build both local images from the checkout. Use Docker Engine and Compose with named-volume subpath support and Compose 2.33.1 or later for gateway selection. The drill uses its own application tag so it runs against the current archive and rolling code. [Volume subpaths](https://docs.docker.com/engine/storage/volumes/#mount-a-volume-subdirectory) [Compose gateway priority](https://docs.docker.com/reference/compose-file/services/#gw_priority)

```sh
docker --context default build -t telega-backup:telegram-live-drill .
docker --context default build -t telega-telegram-bot-api:10.3-r1 docker/telegram-api
```

## Execute the small trial

After owner authorization, run from the checkout root. Add `--context` for a different trusted local Docker context.

```bash
.venv/bin/python scripts/telegram_live.py run --authorize-live --case small \
  --credential-dir "$telega_live_inputs" --report-dir "$telega_live_reports"
```

The runner creates a uniquely named Compose project. It generates two allocated synthetic components, a temporary age identity and distinct snapshot and catalog Minisign key pairs. It uploads through the first Bot API server, confirms `logOut` there, and checks the uploader has stopped before starting the fresh server. Each server gets private work, files and HTTP spool volumes. The files volume contains the TDLib temporary and document directories. Clients and the monitor mount only the read-only `documents` subdirectory. The library checks that the verification cache is initially empty and has a different identity. It reads back every signed object, releases the eligible application parts, and publishes the catalog. [Rolling upload policy](rolling-uploads.md) [Official server handover](https://github.com/tdlib/telegram-bot-api#moving-a-bot-from-one-local-server-to-another)

A fresh recovery container has the public-key bootstrap, trusted checkpoint, expected fixture hashes and age identity. It has a fresh output volume and no mounts for the upload workspace, source fixtures, receipts or private signing keys. It discovers the authenticated catalog by explicit reference and compares both selective and full recovery against the generated file sizes and SHA-256 values. With `--pin`, it also requires the signed catalog to be discoverable via the channel pin. Recovery uses the verifier's Bot API service after independent readback.

## Execute the full-part trial separately

Review the successful small report and authorize the larger transfer separately. The large fixture writes 1,900,000,000 bytes plus 2 MiB of pseudorandom data, then requires exactly one encrypted part of 1,900,000,000 bytes. Archive headers and the remaining ciphertext go in subsequent parts. The second component remains small. Budget space for the input, application staging, both API caches, HTTP spool and recovered TARs. Allow at least 20 GiB of free space for a default single-filesystem trial as a planning estimate, and account for the application's free-space reserve and any quotas.

```bash
.venv/bin/python scripts/telegram_live.py run --authorize-live --case full-part \
  --credential-dir "$telega_live_inputs" --report-dir "$telega_live_reports" \
  --api-timeout 3600 --phase-timeout 10800
```

## Validate the guarded rolling deployment

Use a separate approved verifier bot with read access to the same test channel and provision an owner-only verifier token file. Use the Compose rolling profile and guarded outbox settings. Generate two disposable components with 48 MiB and 4 KiB of allocated pseudorandom bytes, saving their sizes and SHA-256 digests. Set `TELEGA_ROLLING_PART_BYTES=8388608` and `TELEGA_ROLLING_MAX_PARTS=3`. This fixture needs about 250 MiB of Telegram payload traffic or less and 256 MiB of test disk capacity above the reserve. Check the Docker storage filesystem before starting. [Rolling deployment](telegram-storage.md#rolling-uploads)

Require more than three successful outbox sends, distinct independent verification receipts, release of every verified part and zero retained native document files after capture. Publish the signed catalog without pinning. Stop the uploader after confirmed logout, then provision fresh API work, files and spool volumes. Give recovery only the independent recovery kit, expected fixture digests, a temporary age identity and fresh destinations. Compare all restored digests in both the full and selective cases. Sample the application, spool, API and verifier allocations together, counting the outbox alias and original part as one inode. [Recovery kit](remote-catalog.md#emergency-recovery-kit) [Measured evidence](telegram-verification-design.md#guarded-upload-path)

Native verification of a full-size part and live pin discovery each require separate authorization. Allow the applicable edit-messages permission before attempting a pin.

## Reports and interruption

The report is JSON in the protected report directory. It records phase timings, payload counts, verification and recovery results, sanitized failures, and sampled allocated-byte peaks for application staging, upload document cache, upload HTTP spool, verification cache and verification HTTP spool. Explicit API rejections include the method, HTTP status and an allowlisted description when available. Sampling occurs every 200 ms plus traversal overhead. Short-lived spool allocations can fall between samples. The reported upload and verification rates use phase wall time and archive ciphertext bytes.

The runner stops its services and preserves the isolated volumes, including private test evidence and temporary keys. It performs no remote deletion. If a send or logout is uncertain, keep the project and inspect the reported phase before authorizing work with the same bot. A forced kill can leave services running. Stop only the printed test project. Preserve outstanding unverified parts and avoid dumping Docker logs, raw Bot API responses or file paths from the API volumes.

```bash
telega_live_project='telega-live-REPLACE_WITH_PRINTED_RUN_ID'
if [[ "$telega_live_project" =~ ^telega-live-[0-9a-f]{16}$ ]]; then
    docker --context default compose --env-file /dev/null \
      -p "$telega_live_project" -f docker/telegram-live/compose.yaml \
      --profile upload --profile cold stop --timeout 20
fi
```

If `getFile` returns HTTP 400 after a same-bot handover, check the Bot API files and documents mount layout before moving the session again. A complete temporary download alongside a zero-byte destination can indicate that TDLib could not rename the file across mounts. Keep the sealed transfer journal and verify cache provenance before any resumed readback. [TDLib download finalization](https://github.com/tdlib/td/blob/bc9c263e2bfee06aaab41e82db51a103376030bc/td/telegram/files/FileLoaderUtils.cpp#L117-L130)

The authorized small and full-part live drills passed independent readback, signed catalog discovery and full and selective recovery. The full-part drill verified an encrypted part of exactly 1,900,000,000 bytes. [Verification design](telegram-verification-design.md)
