"""A private Bot API request boundary for validated rolling ciphertext."""

import fcntl
import hashlib
import hmac
import json
import os
import re
import sys
from collections.abc import Iterator
from contextlib import ExitStack
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Protocol
from uuid import UUID

from .archive_parts import _same_version
from .errors import ArchiveError
from .rolling_journal import (
    _MARKER,
    _RECORDS,
    RollingObjectState,
    RollingPhase,
    _private_child,
    _stored_file,
    _TransferJournal,
)
from .storage import (
    StagingLayout,
    StorageManager,
    _directory,
    _has_marker,
    _marker,
    _mount_id,
    _owned_job,
)
from .storage_provider import ObjectId
from .telegram_api import (
    _FILE_ID,
    MAX_TELEGRAM_OBJECT_BYTES,
    TelegramAPISettings,
    TelegramBotAPI,
    TelegramRateLimited,
    TelegramRejected,
    _document_preamble,
    _unique_fields,
)

_BLOCK = 256 * 1024
_NAME = re.compile(rb'([0-9a-f-]{36}\.(?:bin|catalog))"\r\n')
_MULTIPART = re.compile(r"multipart/form-data; boundary=([0-9a-f]{32})")
_MOUNT = Path("/staging")


class _Rejected(ArchiveError):
    """The guard rejected a request before attempting mutation."""


class _RequestBody(Protocol):
    def read(self, size: int, /) -> bytes: ...

    def readline(self, size: int, /) -> bytes: ...


def _uuid(raw: object, versions: tuple[int, ...] = (4,)) -> UUID:
    if not isinstance(raw, str):
        raise _Rejected("Invalid object coordinate.")
    result = UUID(raw)
    if str(result) != raw or result.version not in versions:
        raise _Rejected("Invalid object coordinate.")
    return result


def _keys(data: dict[str, object], *names: str) -> None:
    if data.keys() != set(names):
        raise _Rejected("Unexpected request fields.")


def _read(stream: _RequestBody, length: int) -> bytes:
    data = stream.read(length)
    if len(data) != length:
        raise _Rejected("An incomplete request was received.")
    return data


class TelegramGateway:
    """Admit only approved requests and derive local filenames from upload intents."""

    def __init__(
        self, api: TelegramBotAPI, transfer: Path, *, allow_pin: bool = False
    ) -> None:
        self.api = api
        self.transfer = transfer
        self.allow_pin = allow_pin

    def json(self, method: str, data: dict[str, object]) -> object:
        if method == "sendStagedDocument":
            return self._staged(data)
        chat = self.api.settings.chat_id
        match method:
            case "getMe" | "logOut":
                _keys(data)
            case "getChat":
                _keys(data, "chat_id")
            case "getChatMember":
                _keys(data, "chat_id", "user_id")
                if (
                    type(data["user_id"]) is not int
                    or data["user_id"] != self.api.settings.bot_id
                ):
                    raise _Rejected("An unapproved bot was requested.")
            case "getFile":
                _keys(data, "file_id")
                identifier = data["file_id"]
                if not isinstance(identifier, str) or not _FILE_ID.fullmatch(
                    identifier
                ):
                    raise _Rejected("Invalid Telegram document reference.")
            case "pinChatMessage" if self.allow_pin:
                _keys(data, "chat_id", "message_id", "disable_notification")
                number = data["message_id"]
                if (
                    type(number) is not int
                    or not 0 < number < 2**31
                    or data["disable_notification"] is not True
                ):
                    raise _Rejected("Invalid catalog pin request.")
            case _:
                raise _Rejected("The requested method is unavailable.")
        if "chat_id" in data and (
            type(data["chat_id"]) is not int or data["chat_id"] != chat
        ):
            raise _Rejected("An unapproved channel was requested.")
        body = json.dumps(data).encode("ascii")
        return self.api._request(
            method,
            lambda: (body,),
            "application/json",
            len(body),
            None,
            upload=method in ("pinChatMessage", "logOut"),
        )

    def multipart(self, kind: str, stream: _RequestBody, length: int) -> object:
        match = _MULTIPART.fullmatch(kind)
        if not match:
            raise _Rejected("Invalid document framing.")
        boundary = match[1]
        before, _, after = _document_preamble(
            boundary, self.api.settings.chat_id, ""
        ).partition(b'filename=""')
        prefix = before + b'filename="'
        if length <= len(prefix) or _read(stream, len(prefix)) != prefix:
            raise _Rejected("Invalid document framing.")
        line = stream.readline(50)
        filename = _NAME.fullmatch(line)
        if not filename or _read(stream, len(after) - 2) != after[2:]:
            raise _Rejected("Invalid document name or framing.")
        name = filename[1].decode("ascii")
        _uuid(name.split(".")[0], (4,) if name.endswith(".catalog") else (4, 5))
        end = f"\r\n--{boundary}--\r\n".encode("ascii")
        size = length - len(prefix) - len(line) - len(after) + 2 - len(end)
        if not 0 < size <= MAX_TELEGRAM_OBJECT_BYTES:
            raise _Rejected("Invalid multipart document size.")

        def chunks() -> Iterator[bytes]:
            remaining = size
            while remaining:
                chunk = _read(stream, min(_BLOCK, remaining))
                remaining -= len(chunk)
                if not remaining and _read(stream, len(end)) != end:
                    # Mutation may have begun. The connection will close incomplete.
                    raise OSError("Incomplete multipart document.")
                yield chunk

        return self.api._send_multipart(name, size, chunks, None, guard=True)

    def _staged(self, data: dict[str, object]) -> object:
        _keys(data, "chat_id", "snapshot", "job", "attempt", "object")
        if (
            type(data["chat_id"]) is not int
            or data["chat_id"] != self.api.settings.chat_id
        ):
            raise _Rejected("An unapproved channel was requested.")
        snapshot = _uuid(data["snapshot"])
        job_name = f"job-{_uuid(data['job'])}"
        attempt = _uuid(data["attempt"])
        identifier = ObjectId(_uuid(data["object"]))
        started = False
        try:
            with ExitStack() as opened:
                root = opened.enter_context(_directory(self.transfer))
                staging = opened.enter_context(_private_child(root, "staging"))
                outbox = opened.enter_context(_private_child(root, "outbox"))
                fcntl.flock(outbox, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if os.listdir(outbox):
                    raise _Rejected(
                        "An unresolved outbox request needs reconciliation."
                    )
                workspace = opened.enter_context(_private_child(staging, "workspace"))
                journal_fd = opened.enter_context(
                    _private_child(workspace, str(snapshot))
                )
                records = opened.enter_context(_private_child(journal_fd, _RECORDS))
                if not _has_marker(journal_fd, _MARKER, _marker(workspace, journal_fd)):
                    raise _Rejected("Unrecognized upload journal.")
                journal = _TransferJournal(
                    Path("."), journal_fd, records, StorageManager()
                )
                head, record = journal.head(), journal.part(identifier)
                if (
                    head.identity.snapshot_id != snapshot
                    or head.phase is not RollingPhase.CAPTURING
                    or head.staging_job != job_name
                    or record is None
                    or record.attempt != attempt
                    or record.state is not RollingObjectState.ATTEMPTING
                    or record.item.metadata is not None
                    or record.item.spec.integrity.size_bytes > MAX_TELEGRAM_OBJECT_BYTES
                ):
                    raise _Rejected("No matching durable part upload intent.")
                registry = opened.enter_context(
                    _private_child(staging, ".telega-staging")
                )
                job, layout = opened.enter_context(_owned_job(registry, job_name))
                if layout is not StagingLayout.ROLLING:
                    raise _Rejected("The ciphertext is outside a rolling job.")
                payload = opened.enter_context(_private_child(job, "payload"))
                parent, stream = opened.enter_context(
                    _stored_file(payload, record.item)
                )
                before = os.fstat(stream.fileno())
                spec = record.item.spec
                if (
                    before.st_size != spec.integrity.size_bytes
                    or before.st_nlink != 1
                    or _mount_id(stream.fileno()) != _mount_id(outbox)
                ):
                    raise _Rejected(
                        "The staged ciphertext has an unsafe identity or size."
                    )
                name = f"{identifier}.bin"
                os.link(
                    record.item.path[-1],
                    name,
                    src_dir_fd=parent,
                    dst_dir_fd=outbox,
                    follow_symlinks=False,
                )
                preserve = False
                try:
                    pinned = os.fstat(stream.fileno())
                    digest = hashlib.sha256()
                    remaining = spec.integrity.size_bytes
                    while remaining:
                        chunk = _read(stream, min(_BLOCK, remaining))
                        digest.update(chunk)
                        remaining -= len(chunk)
                    if (
                        not os.path.samestat(before, pinned)
                        or pinned.st_nlink != 2
                        or pinned.st_size != before.st_size
                        or pinned.st_mtime_ns != before.st_mtime_ns
                        or not _same_version(
                            pinned, os.stat(name, dir_fd=outbox, follow_symlinks=False)
                        )
                        or digest.hexdigest() != spec.integrity.sha256
                        or not _same_version(pinned, os.fstat(stream.fileno()))
                    ):
                        raise _Rejected("The staged ciphertext was substituted.")
                    os.fsync(outbox)
                    body = json.dumps(
                        {
                            "chat_id": self.api.settings.chat_id,
                            "document": f"file:///telegram/outbox/{name}",
                            "disable_notification": True,
                        }
                    ).encode("ascii")
                    started = preserve = True
                    try:
                        result = self.api._request(
                            "sendDocument",
                            lambda: (body,),
                            "application/json",
                            len(body),
                            None,
                            upload=True,
                        )
                    except TelegramRejected:
                        preserve = False
                        raise
                    self.api._document_ack(result, spec, name)
                    if not _same_version(
                        pinned, os.fstat(stream.fileno())
                    ) or not _same_version(
                        pinned, os.stat(name, dir_fd=outbox, follow_symlinks=False)
                    ):
                        raise OSError("Staged ciphertext changed during upload.")
                    preserve = False
                    return result
                finally:
                    if not preserve:
                        os.unlink(name, dir_fd=outbox)
                        os.fsync(outbox)
        except _Rejected:
            raise
        except TelegramRejected:
            raise
        except (ArchiveError, OSError, ValueError):
            if started:
                raise OSError("The outbox outcome needs reconciliation.") from None
            raise _Rejected(
                "The guarded staging object was missing or unsafe."
            ) from None


class _Server(HTTPServer):
    gateway: TelegramGateway

    def handle_error(self, _request: object, _address: object) -> None:
        # The raw request line can contain a bot credential.
        pass


class _Handler(BaseHTTPRequestHandler):
    server: _Server

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(min(10, self.server.gateway.api.settings.timeout))

    def log_message(self, _format: str, *_args: object) -> None:
        pass

    def send_error(
        self, code: int, message: str | None = None, explain: str | None = None
    ) -> None:
        self._answer(code, {"ok": False, "error_code": code})

    def _answer(self, status: int, data: dict[str, object]) -> None:
        body = json.dumps(data).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        gateway = self.server.gateway
        self.connection.settimeout(gateway.api.settings.timeout)
        try:
            parts = self.path.split("/")
            if (
                len(parts) != 3
                or parts[0]
                or not hmac.compare_digest(
                    parts[1].encode(), f"bot{gateway.api.settings.bot_token}".encode()
                )
            ):
                raise _Rejected("Unapproved request route.")
            lengths = self.headers.get_all("Content-Length") or []
            kinds = self.headers.get_all("Content-Type") or []
            if (
                len(lengths) != 1
                or len(kinds) != 1
                or self.headers.get("Transfer-Encoding") is not None
                or not re.fullmatch(r"[0-9]{1,10}", lengths[0])
            ):
                raise _Rejected("Invalid request length or content type.")
            size = int(lengths[0])
            if parts[2] == "sendDocument" and size <= MAX_TELEGRAM_OBJECT_BYTES + 1024:
                outcome = gateway.multipart(kinds[0], self.rfile, size)
            elif kinds[0] == "application/json" and 0 < size <= 8192:
                data = json.loads(
                    _read(self.rfile, size), object_pairs_hook=_unique_fields
                )
                if not isinstance(data, dict):
                    raise _Rejected("Invalid request object.")
                outcome = gateway.json(parts[2], data)
            else:
                raise _Rejected("Unsupported request encoding.")
        except (_Rejected, ValueError, RecursionError):
            self._answer(
                400,
                {
                    "ok": False,
                    "error_code": 400,
                    "description": "Guard rejected the request.",
                },
            )
        except TelegramRateLimited as error:
            self._answer(
                429,
                {
                    "ok": False,
                    "error_code": 429,
                    "parameters": {"retry_after": error.retry_after},
                },
            )
        except TelegramRejected as error:
            details = error.details or {}
            self._answer(
                error.code,
                {
                    "ok": False,
                    "error_code": error.code,
                    "description": details.get("description"),
                },
            )
        except (ArchiveError, OSError):
            self._answer(502, {"ok": False, "error_code": 502})
        else:
            self._answer(200, {"ok": True, "result": outcome})


def main() -> None:
    if sys.argv[1:] == ["--prepare"]:
        with (
            _directory(_MOUNT) as root,
            _private_child(root, "staging", create=True) as staging,
            _private_child(staging, "workspace", create=True),
            _private_child(root, "outbox", create=True),
        ):
            pass
        return
    if sys.argv[1:]:
        raise ValueError("Invalid Telegram gateway operation.")
    settings = TelegramAPISettings.from_environment(os.environ)
    api = TelegramBotAPI(replace(settings, maximum_attempts=1))
    listen = os.environ.get("TELEGA_TELEGRAM_GATEWAY_BIND", "telegram-bot-api-internal")
    with _Server((listen, 8081), _Handler) as server:
        server.gateway = TelegramGateway(
            api, _MOUNT, allow_pin=os.environ.get("TELEGA_TELEGRAM_ALLOW_PIN") == "1"
        )
        server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except (ArchiveError, OSError, ValueError):
        raise SystemExit("The Telegram guard could not start.") from None
