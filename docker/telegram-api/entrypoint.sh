#!/bin/sh
set +x
set -eu
umask 077

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

case "${1:-serve}" in
    --help|--version) exec telegram-bot-api "$1" ;;
    serve|prepare-cache) ;;
    *) fail 'Invalid Telegram API launcher command.' ;;
esac

if [ -n "${TELEGA_TELEGRAM_SECRET_CONFLICT:-}" ]; then
    fail 'Select one Telegram secret source using Docker secrets.'
fi

read_secret() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    mode=$(stat -c '%a' "$1" 2>/dev/null) || return 1
    case "$mode" in
        *[04]0) ;;
        *) return 1 ;;
    esac
    size=$(stat -c '%s' "$1" 2>/dev/null) || return 1
    [ "$size" -gt 0 ] && [ "$size" -le 160 ] || return 1
    head -c 161 "$1" 2>/dev/null
}

secret_value() {
    if [ -e "$1" ] || [ -L "$1" ]; then
        [ -z "$2" ] || fail 'Select one source for each Telegram credential.'
        read_secret "$1" || fail "$3"
    elif [ -n "$2" ]; then
        printf '%s' "$2"
    else
        fail "$3"
    fi
}

TELEGRAM_API_ID=$(secret_value /run/secrets/telegram-api-id "${TELEGRAM_API_ID:-}" \
    'The Telegram API ID requires a private regular secret file or an environment value.') || exit 1
TELEGRAM_API_HASH=$(secret_value /run/secrets/telegram-api-hash "${TELEGRAM_API_HASH:-}" \
    'The Telegram API hash requires a private regular secret file or an environment value.') || exit 1
bot_token=$(secret_value /run/secrets/telegram-bot-token "${TELEGRAM_BOT_TOKEN:-}" \
    'The Telegram bot token requires a private regular secret file or an environment value.') || exit 1
unset TELEGRAM_BOT_TOKEN
case "$TELEGRAM_API_ID" in
    ''|0*|*[!0-9]*) fail 'Invalid Telegram API ID.' ;;
esac
case "$TELEGRAM_API_HASH" in
    *[!0-9a-fA-F]*) fail 'Invalid Telegram API hash.' ;;
esac
[ "${#TELEGRAM_API_HASH}" -eq 32 ] || fail 'Invalid Telegram API hash.'
case "$bot_token" in
    *:*) ;;
    *) fail 'Invalid Telegram bot token.' ;;
esac
bot_id=${bot_token%%:*}
bot_key=${bot_token#*:}
case "$bot_id" in
    ''|0*|*[!0-9]*) fail 'Invalid Telegram bot ID.' ;;
esac
case "$bot_key" in
    ''|*[!a-zA-Z0-9_-]*) fail 'Invalid Telegram bot token.' ;;
esac
[ "${#bot_key}" -ge 32 ] || fail 'Invalid Telegram bot token.'
[ "${#bot_token}" -le 80 ] || fail 'Invalid Telegram bot token.'
[ "${#bot_id}" -le 16 ] && [ "$bot_id" -lt 4503599627370496 ] ||
    fail 'Invalid Telegram bot ID.'

work=${TELEGRAM_BOT_API_WORK_DIR:-/telegram/work}
files=${TELEGRAM_BOT_API_FILES_DIR:-/telegram/files}
files=${files%/}
temp=${TELEGRAM_BOT_API_TEMP_DIR:-/telegram/tmp}
documents=$files/documents
if [ ! -d "$documents" ]; then
    mkdir -- "$documents" 2>/dev/null || fail 'Cannot prepare the document cache.'
fi
[ ! -L "$documents" ] || fail 'Unsafe document cache directory.'
namespace=$files/$bot_token
if [ ! -d "$namespace" ]; then
    mkdir -- "$namespace" 2>/dev/null || fail 'Cannot prepare the bot file directory.'
fi
[ ! -L "$namespace" ] || fail 'Unsafe bot file directory.'
# TDLib renames completed downloads from its temporary file directory into documents.
mount_id() {
    awk '$1 == "mnt_id:" { print $2; exit }' /proc/self/fdinfo/3 2>/dev/null 3<"$1"
}
namespace_mount=$(mount_id "$namespace") || fail 'Cannot identify the Bot API file mount.'
documents_mount=$(mount_id "$documents") || fail 'Cannot identify the document cache mount.'
[ -n "$namespace_mount" ] && [ "$namespace_mount" = "$documents_mount" ] ||
    fail 'The Bot API file directory and document cache must share one mount.'
if [ -L "$namespace/documents" ]; then
    [ "$(readlink -- "$namespace/documents" 2>/dev/null)" = "$documents" ] ||
        fail 'The bot document directory points at an unexpected location.'
else
    ln -s -- "$documents" "$namespace/documents" 2>/dev/null ||
        fail 'The bot document directory is already in use or unavailable.'
fi

marker=$documents/.telega-cache-id
if [ ! -e "$marker" ]; then
    (set -C; cat /proc/sys/kernel/random/uuid > "$marker") ||
        fail 'Cannot initialize the document cache identity.'
fi
[ -f "$marker" ] && [ ! -L "$marker" ] || fail 'Unsafe document cache identity.'
[ "${1:-serve}" = serve ] || exit 0

bind_host=${TELEGRAM_BOT_API_BIND_HOST:-telegram-bot-api-internal}
bind_ip=$(getent ahostsv4 "$bind_host" 2>/dev/null |
    awk '!seen[$1]++ { address=$1; count++ } END { if (count == 1) print address }')
case "$bind_ip" in
    ''|0.0.0.0|*[!0-9.]*) fail 'Cannot resolve a unique internal Bot API bind address.' ;;
esac

export TELEGRAM_API_ID TELEGRAM_API_HASH
exec telegram-bot-api --local --http-port=8081 \
    --http-ip-address="$bind_ip" \
    --dir="$work" --files-dir="$files" --temp-dir="$temp" \
    --filter="$bot_id/4503599627370496" --verbosity=0 --memory-verbosity=0
