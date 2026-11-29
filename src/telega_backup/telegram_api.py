"""Bounded HTTP requests to the official self-hosted Telegram Bot API."""

import ipaddress
import json
import math
import os
import re
import selectors
import socket as sockets
import stat
import time
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from .storage_provider import (
    CancellationCheck,
    ObjectNotFound,
    ObjectSpec,
    ProviderError,
    TransferUncertain,
    _check_transfer_cancelled,
)

# A decimal bound leaves room below the local server's documented 2,000 MB.
MAX_TELEGRAM_OBJECT_BYTES = 2_000_000_000
_MAX_JSON_BYTES = 1024 * 1024
_MAX_TELEGRAM_ID = 2**52 - 1
_TOKEN = re.compile(r"([1-9][0-9]{0,15}):[A-Za-z0-9_-]{32,128}")
_FILE_ID = re.compile(r"[A-Za-z0-9_=-]{1,4096}")
_HOST = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
_DIAGNOSTIC_METHODS = frozenset(
    {
        "getMe",
        "getChat",
        "getChatMember",
        "sendDocument",
        "sendStagedDocument",
        "getFile",
        "pinChatMessage",
        "logOut",
    }
)
_SAFE_REJECTION_DESCRIPTIONS = {
    description.casefold(): description
    for description in (
        "Bad Request: wrong file_id or the file is temporarily unavailable",
        "Bad Request: invalid file_id",
        "Bad Request: wrong remote file identifier specified",
        "Bad Request: file reference expired",
        "Bad Request: file is too big",
        "Bad Request: chat not found",
        "Bad Request: user not found",
        "Bad Request: message to pin not found",
        "Bad Request: not enough rights to pin a message",
        "Forbidden: bot is not a member of the channel chat",
        "Forbidden: bot was kicked from the channel chat",
        "Unauthorized",
        "Not Found",
        "Too Many Requests",
    )
}


def telegram_rejection_details(
    method: object, status: object, description: object
) -> dict[str, int | str] | None:
    """Render only known descriptions and method names, including across process boundaries."""
    if (
        not isinstance(method, str)
        or method not in _DIAGNOSTIC_METHODS
        or type(status) is not int
        or not 400 <= status <= 499
    ):
        return None
    safe = (
        _SAFE_REJECTION_DESCRIPTIONS.get(description.casefold())
        if isinstance(description, str) and len(description) <= 160
        else None
    )
    return {
        "method": method,
        "http_status": status,
        "description": safe or "Telegram response description omitted.",
    }


class TelegramProtocolError(ProviderError):
    """An API response could not be validated."""


class TelegramDestinationError(ProviderError):
    """The API, bot or destination did not match the approved private channel."""


class TelegramUnavailable(ProviderError):
    """A Telegram API request could not reach a usable server."""


class TelegramRejected(ProviderError):
    """Telegram explicitly rejected a request."""

    def __init__(
        self, code: int, *, method: str | None = None, description: object = None
    ) -> None:
        self.code = code
        self.details = telegram_rejection_details(method, code, description)
        if self.details is None:
            super().__init__(f"Telegram rejected the request (HTTP {code}).")
        else:
            super().__init__(
                f"Telegram rejected {self.details['method']} (HTTP {code}). "
                f"{self.details['description']}"
            )


class TelegramRateLimited(TelegramRejected):
    """Telegram requires a delay before another attempt."""

    def __init__(self, retry_after: int, *, method: str | None = None) -> None:
        self.retry_after = retry_after
        super().__init__(429, method=method, description="Too Many Requests")


class TelegramUploadUncertain(TransferUncertain):
    """A document may have been posted. Reconcile before attempting another upload."""


@dataclass(frozen=True, slots=True)
class TelegramAPISettings:
    endpoint: str = field(repr=False)
    chat_id: int = field(repr=False)
    bot_token: str = field(repr=False)
    timeout: float = 900
    maximum_attempts: int = 3
    maximum_retry_after: int = 60
    upload_mode: str = "multipart"
    host: str = field(init=False, repr=False)
    port: int = field(init=False, repr=False)
    bot_id: int = field(init=False, repr=False)

    def __post_init__(self) -> None:
        host, port = _endpoint(self.endpoint)
        if self.upload_mode not in ("multipart", "outbox"):
            raise TelegramDestinationError(
                "Select multipart or outbox Telegram uploads."
            )
        token = (
            _TOKEN.fullmatch(self.bot_token)
            if isinstance(self.bot_token, str)
            else None
        )
        if (
            token is None
            or len(self.bot_token) > 80
            or int(token[1]) > _MAX_TELEGRAM_ID
        ):
            raise TelegramDestinationError("Invalid Telegram bot credential.")
        if type(self.chat_id) is not int or not -_MAX_TELEGRAM_ID <= self.chat_id < 0:
            raise TelegramDestinationError(
                "Supply the approved private channel's numeric ID."
            )
        if (
            type(self.maximum_attempts) is not int
            or not 1 <= self.maximum_attempts <= 10
            or type(self.maximum_retry_after) is not int
            or not 0 <= self.maximum_retry_after <= 3600
            or type(self.timeout) not in (int, float)
            or not math.isfinite(self.timeout)
            or not 0 < self.timeout <= 3600
        ):
            raise TelegramDestinationError(
                "Invalid Telegram timeout or retry settings."
            )
        object.__setattr__(self, "host", host)
        object.__setattr__(self, "port", port)
        object.__setattr__(self, "bot_id", int(token[1]))

    @classmethod
    def from_environment(cls, environment: Mapping[str, str]) -> "TelegramAPISettings":
        if environment.get("TELEGA_TELEGRAM_SECRET_CONFLICT"):
            raise TelegramDestinationError("Select one Telegram secret source.")
        chat_value = _setting_alias(
            environment, "TELEGRAM_CHAT_ID", "TELEGA_TELEGRAM_CHAT_ID"
        )
        chat_file = environment.get("TELEGRAM_CHAT_ID_FILE")
        token_file = _setting_alias(
            environment, "TELEGRAM_BOT_TOKEN_FILE", "TELEGA_TELEGRAM_TOKEN_FILE"
        )
        bot_token = environment.get("TELEGRAM_BOT_TOKEN")
        if (chat_value and chat_file) or (bot_token and token_file):
            raise TelegramDestinationError(
                "Select one source for each Telegram setting."
            )
        if chat_file:
            chat_value = _read_private_setting(Path(chat_file), "channel ID")
        if token_file:
            bot_token = _read_private_setting(Path(token_file), "bot credential")
        try:
            if not chat_value or not bot_token:
                raise ValueError
            chat_id = int(chat_value)
            endpoint = environment["TELEGA_TELEGRAM_ENDPOINT"]
            timeout = float(environment.get("TELEGA_TELEGRAM_TIMEOUT", "900"))
        except (KeyError, ValueError):
            raise TelegramDestinationError(
                "Configure the local API endpoint, channel ID and bot credential."
            ) from None
        return cls(
            endpoint,
            chat_id,
            bot_token,
            timeout=timeout,
            upload_mode=environment.get("TELEGA_TELEGRAM_UPLOAD_MODE", "multipart"),
        )


def _setting_alias(environment: Mapping[str, str], name: str, alias: str) -> str | None:
    value, legacy = environment.get(name), environment.get(alias)
    if value and legacy and value != legacy:
        raise TelegramDestinationError(f"Conflicting definitions for {name}.")
    return value or legacy


def _endpoint(value: str) -> tuple[str, int]:
    try:
        if any(ord(character) < 33 for character in value):
            raise ValueError
        parts = urlsplit(value)
        host, port = parts.hostname, parts.port
        if (
            parts.scheme != "http"
            or not host
            or not port
            or parts.path not in ("", "/")
            or parts.username is not None
            or parts.password is not None
            or "?" in value
            or "#" in value
        ):
            raise ValueError
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if not _HOST.fullmatch(host):
                raise ValueError from None
        else:
            if not _private_address(address):
                raise ValueError
    except (ValueError, TypeError):
        raise TelegramDestinationError(
            "Use an explicit internal HTTP host and port for the self-hosted Telegram API."
        ) from None
    return host, port


def _private_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (address.is_private or address.is_loopback) and not (
        address.is_unspecified or address.is_multicast
    )


def _read_private_setting(path: Path, setting: str) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as file:
            attributes = os.fstat(file.fileno())
            if (
                not stat.S_ISREG(attributes.st_mode)
                or attributes.st_mode & 0o037
                or not 0 < attributes.st_size <= 160
            ):
                raise ValueError
            data = file.read(161)
            if not 0 < len(data) <= 160:
                raise ValueError
            return data.decode("ascii").strip("\r\n")
    except (OSError, ValueError):
        raise TelegramDestinationError(
            f"The {setting} file must be a readable private regular file."
        ) from None


@dataclass(frozen=True, slots=True)
class TelegramFile:
    file_id: str = field(repr=False)
    file_unique_id: str = field(repr=False)
    size_bytes: int

    def __post_init__(self) -> None:
        if (
            not isinstance(self.file_id, str)
            or not _FILE_ID.fullmatch(self.file_id)
            or not isinstance(self.file_unique_id, str)
            or not _FILE_ID.fullmatch(self.file_unique_id)
            or self.file_id == self.file_unique_id
            or type(self.size_bytes) is not int
            or not 0 < self.size_bytes <= MAX_TELEGRAM_OBJECT_BYTES
        ):
            raise TelegramProtocolError(
                "Invalid Telegram document identifiers or size."
            )


@dataclass(frozen=True, slots=True)
class PinnedCatalogDocument:
    object_id: UUID
    message_id: int = field(repr=False)
    file: TelegramFile


class TelegramBotAPI:
    def __init__(self, settings: TelegramAPISettings) -> None:
        self.settings = settings

    def validate_destination(
        self,
        cancelled: CancellationCheck | None = None,
        *,
        posting: bool = True,
        pinning: bool = False,
    ) -> dict[str, object]:
        bot = self._json("getMe", {}, cancelled)
        if bot.get("is_bot") is not True or _integer(bot, "id") != self.settings.bot_id:
            raise TelegramDestinationError(
                "The Telegram API identified a different bot."
            )
        chat = self._json("getChat", {"chat_id": self.settings.chat_id}, cancelled)
        self._check_chat(chat)
        member = self._json(
            "getChatMember",
            {"chat_id": self.settings.chat_id, "user_id": self.settings.bot_id},
            cancelled,
        )
        user = _object(member.get("user"))
        if (
            _integer(user, "id") != self.settings.bot_id
            or user.get("is_bot") is not True
            or member.get("status") not in ("administrator", "member", "creator")
        ):
            raise TelegramDestinationError(
                "The approved bot must be a member of the private channel."
            )
        if posting and (
            member.get("status") != "administrator"
            or member.get("can_post_messages") is not True
        ):
            raise TelegramDestinationError(
                "The bot needs posting permission in the approved private channel."
            )
        if pinning and (
            member.get("status") != "administrator"
            or member.get("can_edit_messages") is not True
        ):
            raise TelegramDestinationError(
                "Automatic channel pinning requires explicit edit-messages permission."
            )
        return chat

    def pinned_catalog(
        self, cancelled: CancellationCheck | None = None
    ) -> PinnedCatalogDocument:
        chat = self.validate_destination(cancelled, posting=False)
        value = chat.get("pinned_message")
        if value is None:
            raise ObjectNotFound("The private channel has no pinned catalog document.")
        message = _object(value)
        document = message.get("document")
        if not isinstance(document, dict):
            raise ObjectNotFound("The pinned message is not a catalog document.")
        name = document.get("file_name")
        if not isinstance(name, str) or not name.endswith(".catalog"):
            raise ObjectNotFound("The pinned document is not a catalog package.")
        self._check_chat(_object(message.get("chat")))
        identifier = name.removesuffix(".catalog")
        try:
            object_id = UUID(identifier)
        except ValueError:
            raise TelegramProtocolError("Invalid pinned catalog filename.") from None
        message_id = _integer(message, "message_id")
        if (
            object_id.version != 4
            or str(object_id) != identifier
            or not 0 < message_id <= _MAX_TELEGRAM_ID
        ):
            raise TelegramProtocolError(
                "Invalid pinned catalog document or message identifier."
            )
        return PinnedCatalogDocument(object_id, message_id, _file(document))

    def pin_catalog(
        self, message_id: int, cancelled: CancellationCheck | None = None
    ) -> None:
        if type(message_id) is not int or not 0 < message_id <= _MAX_TELEGRAM_ID:
            raise TelegramProtocolError("Invalid catalog message identifier.")
        data = json.dumps(
            {
                "chat_id": self.settings.chat_id,
                "message_id": message_id,
                "disable_notification": True,
            }
        ).encode("ascii")
        result = self._request(
            "pinChatMessage",
            lambda: (data,),
            "application/json",
            len(data),
            cancelled,
            upload=True,
        )
        if result is not True:
            raise _uncertain()

    def send_document(
        self,
        spec: ObjectSpec,
        read: Callable[[], Iterable[bytes]],
        cancelled: CancellationCheck | None,
        *,
        catalog: bool = False,
    ) -> tuple[int, TelegramFile]:
        if (
            not isinstance(spec.object_id, UUID)
            or spec.integrity.size_bytes > MAX_TELEGRAM_OBJECT_BYTES
        ):
            raise TelegramProtocolError(
                "Invalid Telegram upload object identity or size."
            )
        suffix = "catalog" if catalog else "bin"
        name = f"{spec.object_id}.{suffix}"
        result = self._send_multipart(name, spec.integrity.size_bytes, read, cancelled)
        return self._document_ack(result, spec, name)

    def send_staged_document(
        self,
        spec: ObjectSpec,
        snapshot: UUID,
        job: UUID,
        attempt: UUID,
        cancelled: CancellationCheck | None,
    ) -> tuple[int, TelegramFile]:
        """Address a journaled part at the guard using identifiers only."""
        data = json.dumps(
            {
                "chat_id": self.settings.chat_id,
                "snapshot": str(snapshot),
                "job": str(job),
                "attempt": str(attempt),
                "object": str(spec.object_id),
            }
        ).encode("ascii")
        result = self._request(
            "sendStagedDocument",
            lambda: (data,),
            "application/json",
            len(data),
            cancelled,
            upload=True,
        )
        return self._document_ack(result, spec, f"{spec.object_id}.bin")

    def _send_multipart(
        self,
        name: str,
        size: int,
        read: Callable[[], Iterable[bytes]],
        cancelled: CancellationCheck | None,
        *,
        guard: bool = False,
    ) -> object:
        boundary = uuid4().hex
        start = _document_preamble(boundary, self.settings.chat_id, name)
        end = f"\r\n--{boundary}--\r\n".encode("ascii")

        def body() -> Iterable[bytes]:
            yield start
            if guard:
                marker = f"--{boundary}".encode("ascii")
                suffix = b""
                for chunk in read():
                    span = suffix + chunk
                    if marker in span:
                        raise TelegramProtocolError("Invalid document framing.")
                    suffix = span[-len(marker) :]
                    yield chunk
            else:
                yield from read()
            yield end

        return self._request(
            "sendDocument",
            body,
            f"multipart/form-data; boundary={boundary}",
            len(start) + size + len(end),
            cancelled,
            upload=True,
        )

    def _document_ack(
        self, result: object, spec: ObjectSpec, name: str
    ) -> tuple[int, TelegramFile]:
        try:
            message = _object(result)
            self._check_chat(_object(message.get("chat")))
            message_id = _integer(message, "message_id")
            document = _object(message.get("document"))
            file = _file(document)
            if (
                not 0 < message_id <= _MAX_TELEGRAM_ID
                or file.size_bytes != spec.integrity.size_bytes
                or document.get("file_name") != name
            ):
                raise TelegramProtocolError(
                    "The acknowledged document did not match the upload."
                )
            return message_id, file
        except (TelegramProtocolError, TelegramDestinationError):
            raise _uncertain() from None

    def get_file(
        self, reference: TelegramFile, cancelled: CancellationCheck | None
    ) -> str:
        result = self._json("getFile", {"file_id": reference.file_id}, cancelled)
        file = _file(result)
        if (
            file.file_unique_id != reference.file_unique_id
            or file.size_bytes != reference.size_bytes
        ):
            raise TelegramProtocolError(
                "The downloaded file reference differs from the upload."
            )
        path = result.get("file_path")
        if not isinstance(path, str) or not 0 < len(path) <= 4096:
            raise TelegramProtocolError(
                "The local API did not return a usable document path."
            )
        return path

    def _check_chat(self, chat: dict[str, object]) -> None:
        if (
            _integer(chat, "id") != self.settings.chat_id
            or chat.get("type") != "channel"
            or chat.get("username") is not None
            or chat.get("active_usernames") not in (None, [])
        ):
            raise TelegramDestinationError(
                "The configured chat is not the approved private channel."
            )

    def _json(
        self, method: str, args: dict[str, object], cancelled: CancellationCheck | None
    ) -> dict[str, object]:
        data = json.dumps(args).encode("ascii")
        return _object(
            self._request(
                method, lambda: (data,), "application/json", len(data), cancelled
            )
        )

    def _request(
        self,
        method: str,
        body: Callable[[], Iterable[bytes]],
        content_type: str,
        length: int,
        cancelled: CancellationCheck | None,
        *,
        upload: bool = False,
    ) -> object:
        for attempt in range(self.settings.maximum_attempts):
            _check_transfer_cancelled(cancelled)
            try:
                return self._attempt(
                    method, body, content_type, length, cancelled, upload=upload
                )
            except TelegramRateLimited as error:
                if (
                    attempt + 1 == self.settings.maximum_attempts
                    or error.retry_after > self.settings.maximum_retry_after
                ):
                    raise
                _retry_wait(error.retry_after, cancelled)
            except TelegramUnavailable:
                if attempt + 1 == self.settings.maximum_attempts:
                    raise
                _retry_wait(min(2**attempt * 0.25, 2), cancelled)
        raise TelegramUnavailable("Telegram retry attempts exhausted.")

    def _attempt(
        self,
        method: str,
        body: Callable[[], Iterable[bytes]],
        content_type: str,
        length: int,
        cancelled: CancellationCheck | None,
        *,
        upload: bool,
    ) -> object:
        connection = HTTPConnection(
            self.settings.host,
            self.settings.port,
            timeout=min(self.settings.timeout, 10),
        )
        started = False
        try:
            connection.connect()
            socket = connection.sock
            if socket is None or not _private_address(
                ipaddress.ip_address(socket.getpeername()[0])
            ):
                raise TelegramDestinationError(
                    "The Telegram API connection did not reach a private address."
                )
            socket.settimeout(self.settings.timeout)
            _check_transfer_cancelled(cancelled)
            started = True
            connection.request(
                "POST",
                f"/bot{self.settings.bot_token}/{method}",
                body=body(),
                headers={"Content-Type": content_type, "Content-Length": str(length)},
            )
            _wait_for_response(socket, self.settings.timeout, cancelled)
            with connection.getresponse() as response:
                if 500 <= response.status <= 599:
                    if upload:
                        raise _uncertain()
                    raise TelegramUnavailable(
                        "The Telegram API server is temporarily unavailable."
                    )
                return _reply(
                    response.status, response.read(_MAX_JSON_BYTES + 1), method=method
                )
        except (TelegramRejected, TelegramUploadUncertain, TelegramUnavailable):
            raise
        except (OSError, HTTPException):
            if upload and started:
                raise _uncertain() from None
            raise TelegramUnavailable(
                "A connection to the local Telegram API failed or timed out."
            ) from None
        except ProviderError:
            if upload and started:
                raise _uncertain() from None
            raise
        finally:
            with suppress(OSError):
                connection.close()


def _document_preamble(boundary: str, chat_id: int, name: str) -> bytes:
    return (
        f'--{boundary}\r\nContent-Disposition: form-data; name="chat_id"\r\n\r\n'
        f"{chat_id}\r\n"
        f'--{boundary}\r\nContent-Disposition: form-data; name="disable_notification"\r\n\r\ntrue\r\n'
        f'--{boundary}\r\nContent-Disposition: form-data; name="document"; filename="{name}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode("ascii")


def _reply(status: int, body: bytes, *, method: str | None = None) -> object:
    if not 0 < len(body) <= _MAX_JSON_BYTES:
        raise TelegramProtocolError("Telegram returned an invalid response size.")
    try:
        result = _object(json.loads(body, object_pairs_hook=_unique_fields))
    except (ValueError, RecursionError):
        raise TelegramProtocolError("Telegram returned invalid JSON.") from None
    if status == 200 and result.get("ok") is True and "result" in result:
        return result["result"]
    if (
        400 <= status <= 499
        and result.get("ok") is False
        and _integer(result, "error_code") == status
    ):
        if status == 429:
            seconds = _integer(_object(result.get("parameters")), "retry_after")
            if seconds <= 0:
                raise TelegramProtocolError(
                    "Telegram returned an invalid retry interval."
                )
            raise TelegramRateLimited(seconds, method=method)
        raise TelegramRejected(
            status, method=method, description=result.get("description")
        )
    raise TelegramProtocolError("Telegram returned an unexpected response.")


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise TelegramProtocolError("Telegram returned an invalid object.")
    return value


def _integer(value: dict[str, object], key: str) -> int:
    item = value.get(key)
    if type(item) is not int:
        raise TelegramProtocolError("Telegram returned an invalid numeric field.")
    return item


def _file(value: dict[str, object]) -> TelegramFile:
    file_id, unique_id = value.get("file_id"), value.get("file_unique_id")
    if not isinstance(file_id, str) or not isinstance(unique_id, str):
        raise TelegramProtocolError("Telegram omitted a required file identifier.")
    return TelegramFile(file_id, unique_id, _integer(value, "file_size"))


def _retry_wait(seconds: float, cancelled: CancellationCheck | None) -> None:
    until = time.monotonic() + seconds
    while (remaining := until - time.monotonic()) > 0:
        _check_transfer_cancelled(cancelled)
        time.sleep(min(remaining, 0.2))


def _wait_for_response(
    sock: sockets.socket, timeout: float, cancelled: CancellationCheck | None
) -> None:
    if cancelled is None:
        return
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as readable:
        readable.register(sock, selectors.EVENT_READ)
        while True:
            _check_transfer_cancelled(cancelled)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            if readable.select(min(remaining, 0.2)):
                return


def _uncertain() -> TelegramUploadUncertain:
    return TelegramUploadUncertain(
        "The Telegram upload may have been posted. Check the channel before attempting another upload."
    )
