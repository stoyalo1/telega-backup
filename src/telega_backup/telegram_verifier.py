"""Independently retrieve Telegram documents using the official TDLib JSON API."""

import ctypes
import fcntl
import json
import os
import re
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Lock
from typing import Any
from uuid import uuid4

from .archive_parts import _same_version
from .catalog import TelegramLocation
from .rolling import _checked_bytes
from .storage import _directory, _mount_id, _private_directory, check_space
from .storage_provider import (
    CancellationCheck,
    IntegrityError,
    ObjectId,
    ObjectSpec,
    ProviderError,
    ResourceLimitExceeded,
    TransferCancelled,
    UnsafeStoragePath,
    _check_transfer_cancelled,
)
from .telegram_api import TelegramAPISettings, TelegramFile, _read_private_setting
from .telegram_storage import _FILE_NAME, _cache_file, _exclude_cache

_LIBRARY = "libtdjson.so.1.8.67"
_NATIVE_SESSION = Lock()


class TDLibRequestError(ProviderError):
    """A sanitized TDLib status without server-provided text or arguments."""

    def __init__(self, method: str, code: int) -> None:
        super().__init__(f"Telegram verifier {method} returned status {code}.")


class _Client:
    def __init__(self, timeout: float) -> None:
        try:
            lib = ctypes.CDLL(_LIBRARY)
            lib.td_create_client_id.restype = ctypes.c_int
            lib.td_send.argtypes = (ctypes.c_int, ctypes.c_char_p)
            lib.td_send.restype = None
            lib.td_receive.argtypes = (ctypes.c_double,)
            lib.td_receive.restype = ctypes.c_char_p
            lib.td_execute.argtypes = (ctypes.c_char_p,)
            lib.td_execute.restype = ctypes.c_char_p
        except (OSError, AttributeError):
            raise ProviderError(
                "The pinned TDLib verifier library is unavailable."
            ) from None
        lib.td_execute(b'{"@type":"setLogVerbosityLevel","new_verbosity_level":0}')
        self._lib = lib
        self._id = lib.td_create_client_id()
        self._timeout = timeout
        self._closed = False

    def _receive(self, wait: float) -> dict[str, Any]:
        data = self._lib.td_receive(wait)
        if not data:
            return {}
        if len(data) > 4 * 1024 * 1024:
            raise ProviderError("Telegram verifier response exceeds its size limit.")
        try:
            value = json.loads(data)
            if not isinstance(value, dict):
                raise ValueError
        except ValueError:
            raise ProviderError("Telegram verifier returned invalid JSON.") from None
        if value.get("@client_id") != self._id:
            return {}
        if value.get("@type") == "updateAuthorizationState":
            self._closed = (
                value.get("authorization_state", {}).get("@type")
                == "authorizationStateClosed"
            )
        return value

    def call(
        self,
        method: str,
        cancelled: CancellationCheck | None = None,
        **values: object,
    ) -> dict[str, Any]:
        _check_transfer_cancelled(cancelled)
        tag = uuid4().hex
        data = json.dumps({"@type": method, "@extra": tag, **values}).encode("ascii")
        self._lib.td_send(self._id, data)
        end = time.monotonic() + self._timeout
        while (remaining := end - time.monotonic()) > 0:
            _check_transfer_cancelled(cancelled)
            answer = self._receive(min(remaining, 0.2))
            if answer.get("@extra") == tag:
                if answer.get("@type") == "error":
                    code = answer.get("code")
                    raise TDLibRequestError(method, code if type(code) is int else 0)
                return answer
        raise TDLibRequestError(method, 408)

    def close(self) -> None:
        self.call("close")
        end = time.monotonic() + 10
        while not self._closed and (remaining := end - time.monotonic()) > 0:
            self._receive(min(remaining, 0.2))
        if not self._closed:
            raise TDLibRequestError("close", 408)


def _cache_bytes(fd: int, mount: int) -> int:
    if _mount_id(fd) != mount:
        raise UnsafeStoragePath("The verifier cache has an unexpected mount.")
    total = os.fstat(fd).st_blocks * 512
    with os.scandir(fd) as entries:
        for entry in entries:
            item = entry.stat(follow_symlinks=False)
            if stat.S_ISDIR(item.st_mode):
                with _directory(entry.name, fd) as child:
                    total += _cache_bytes(child, mount)
            elif stat.S_ISREG(item.st_mode):
                total += item.st_blocks * 512
            else:
                raise UnsafeStoragePath("The verifier cache contains an unsafe entry.")
    return total


class TDLibTelegramVerifier:
    """One serialized, bounded verifier session with a separate bot and cache."""

    def __init__(
        self,
        client: _Client,
        settings: TelegramAPISettings,
        files: Path,
        state_fd: int,
        files_fd: int,
        credentials_fd: int,
        maximum_cache_bytes: int,
        minimum_free_bytes: int | None = None,
    ) -> None:
        self.bot_id = settings.bot_id
        self.chat_id = settings.chat_id
        self.origin = uuid4()
        self.protected_directories = (state_fd, files_fd, credentials_fd)
        self._client = client
        self._files = files
        self._fd = files_fd
        self._mount = _mount_id(files_fd)
        self._cache_limit = maximum_cache_bytes
        self._minimum_free_bytes = minimum_free_bytes
        self._lock = Lock()
        self._pending: dict[ObjectId, tuple[int, str]] = {}

    @contextmanager
    def read(
        self,
        spec: ObjectSpec,
        location: TelegramLocation,
        cancelled: CancellationCheck | None,
    ) -> Iterator[Iterator[bytes]]:
        if location.bot_id == self.bot_id or location.chat_id != self.chat_id:
            raise IntegrityError(
                "The verifier requires the approved channel and a separate uploader."
            )
        if not 0 < location.message_id < 2**31:
            raise IntegrityError("Invalid Telegram channel message identifier.")
        with self._lock:
            if spec.object_id in self._pending:
                raise IntegrityError(
                    "The prior verifier read has no cleanup confirmation."
                )
            unit = os.fstatvfs(self._fd).f_frsize or 4096
            allocation = ((spec.integrity.size_bytes + unit - 1) // unit + 4) * unit
            if _cache_bytes(self._fd, self._mount) + allocation > self._cache_limit:
                raise ResourceLimitExceeded(
                    "The Telegram verifier cache budget is exhausted."
                )
            check_space(self._fd, allocation, minimum=self._minimum_free_bytes)
            # The Bot API maps its message number to the TDLib server ID this way.
            message_id = location.message_id << 20
            message = self._client.call(
                "getMessage", cancelled, chat_id=self.chat_id, message_id=message_id
            )
            file_id = self._document(message, message_id, spec, location)
            try:
                retrieved = self._client.call(
                    "downloadFile",
                    cancelled,
                    file_id=file_id,
                    priority=1,
                    offset=0,
                    limit=spec.integrity.size_bytes,
                    synchronous=True,
                )
            except (TransferCancelled, TDLibRequestError) as error:
                try:
                    self._client.call(
                        "cancelDownloadFile", file_id=file_id, only_if_pending=False
                    )
                except ProviderError:
                    error.add_note("TDLib did not confirm download cancellation.")
                raise
            local = retrieved.get("local")
            if (
                retrieved.get("id") != file_id
                or not isinstance(local, dict)
                or local.get("is_downloading_completed") is not True
                or not isinstance(local.get("path"), str)
            ):
                raise IntegrityError(
                    "The verifier did not complete its independent download."
                )
            path = Path(local["path"])
            if (
                path.parent != self._files / "documents"
                or str(path) != local["path"]
                or not _FILE_NAME.fullmatch(path.name)
            ):
                raise UnsafeStoragePath(
                    "TDLib returned a path outside its document directory."
                )
            name = path.name
            if _cache_bytes(self._fd, self._mount) > self._cache_limit:
                raise ResourceLimitExceeded(
                    "The Telegram verifier cache exceeded its budget."
                )
            with _directory("documents", self._fd) as docs:
                if _mount_id(docs) != self._mount:
                    raise UnsafeStoragePath(
                        "The verifier documents have an unexpected mount."
                    )
                with _cache_file(docs, name) as stream:
                    before = os.fstat(stream.fileno())
                    consumed = False

                    def chunks() -> Iterator[bytes]:
                        nonlocal consumed
                        yield from _checked_bytes(
                            iter(lambda: stream.read(1024 * 1024), b""),
                            spec.integrity,
                            cancelled,
                        )
                        consumed = True

                    yield chunks()
                    if not consumed or not _same_version(
                        before, os.fstat(stream.fileno())
                    ):
                        raise IntegrityError(
                            "The independent document was not read in full and stable."
                        )
                self._pending[spec.object_id] = (file_id, name)

    def release_verified(
        self, spec: ObjectSpec, cancelled: CancellationCheck | None
    ) -> None:
        """Release the verified scratch file after the application journals receipt."""
        with self._lock:
            pending = self._pending.get(spec.object_id)
            if pending is None:
                raise IntegrityError("The verifier has no matching completed read.")
            file_id, name = pending
            _check_transfer_cancelled(cancelled)
            with _directory("documents", self._fd) as docs:
                if _mount_id(docs) != self._mount:
                    raise UnsafeStoragePath(
                        "The verifier documents have an unexpected mount."
                    )
                if (
                    self._client.call("deleteFile", cancelled, file_id=file_id).get(
                        "@type"
                    )
                    != "ok"
                ):
                    raise IntegrityError(
                        "TDLib did not release the verified cache file."
                    )
                try:
                    os.stat(name, dir_fd=docs, follow_symlinks=False)
                except FileNotFoundError:
                    del self._pending[spec.object_id]
                    return
                raise IntegrityError(
                    "The verified file remained in the verifier cache."
                )

    def _document(
        self,
        message: dict[str, Any],
        message_id: int,
        spec: ObjectSpec,
        location: TelegramLocation,
    ) -> int:
        try:
            content = message["content"]
            document = content["document"]
            file = document["document"]
            remote = file["remote"]
            ref = TelegramFile(remote["id"], remote["unique_id"], file["size"])
            if (
                message["id"] != message_id
                or message["chat_id"] != self.chat_id
                or content["@type"] != "messageDocument"
                or document["file_name"] != f"{spec.object_id}.bin"
                or ref.file_id == location.file_id
                or ref.file_unique_id != location.file_unique_id
                or ref.size_bytes != spec.integrity.size_bytes
                or type(file["id"]) is not int
                or file["id"] <= 0
                or file["local"]["is_downloading_completed"] is not False
            ):
                raise ValueError
        except (KeyError, TypeError, ValueError, ProviderError):
            raise IntegrityError(
                "The verifier message differs from the approved upload."
            ) from None
        return file["id"]


def _authorize(
    client: _Client,
    settings: TelegramAPISettings,
    credentials: Path,
    state: Path,
    files: Path,
    cancelled: CancellationCheck | None,
    application: tuple[int, str] | None,
) -> None:
    if application is None:
        application = _application_credentials(
            _read_private_setting(credentials / "telegram-api-id", "API ID"),
            _read_private_setting(credentials / "telegram-api-hash", "API hash"),
        )
    api_id, api_hash = application
    end = time.monotonic() + 40
    while time.monotonic() < end:
        status = client.call("getAuthorizationState", cancelled).get("@type")
        if status == "authorizationStateReady":
            break
        if status == "authorizationStateWaitTdlibParameters":
            client.call(
                "setTdlibParameters",
                cancelled,
                use_test_dc=False,
                database_directory=str(state),
                files_directory=str(files),
                database_encryption_key="",
                use_file_database=False,
                use_chat_info_database=False,
                use_message_database=False,
                use_secret_chats=False,
                api_id=api_id,
                api_hash=api_hash,
                system_language_code="en",
                device_model="Telega Backup verifier",
                application_version="0.0.1",
            )
        elif status == "authorizationStateWaitPhoneNumber":
            client.call(
                "checkAuthenticationBotToken", cancelled, token=settings.bot_token
            )
        else:
            time.sleep(0.2)
    else:
        raise TDLibRequestError("getAuthorizationState", 408)
    bot = client.call("getMe", cancelled)
    chat = client.call("getChat", cancelled, chat_id=settings.chat_id)
    chat_type = chat.get("type", {})
    if (
        bot.get("id") != settings.bot_id
        or bot.get("type", {}).get("@type") != "userTypeBot"
        or chat.get("id") != settings.chat_id
        or chat_type.get("@type") != "chatTypeSupergroup"
        or chat_type.get("is_channel") is not True
    ):
        raise IntegrityError("The native verifier identified the wrong bot or channel.")
    channel = client.call(
        "getSupergroup", cancelled, supergroup_id=chat_type.get("supergroup_id")
    )
    member = client.call(
        "getChatMember",
        cancelled,
        chat_id=settings.chat_id,
        member_id={"@type": "messageSenderUser", "user_id": settings.bot_id},
    )
    if (channel.get("usernames") or {}).get("active_usernames") or member.get(
        "status", {}
    ).get("@type") not in {
        "chatMemberStatusAdministrator",
        "chatMemberStatusMember",
        "chatMemberStatusCreator",
    }:
        raise IntegrityError(
            "The native verifier needs membership in the approved private channel."
        )


def _application_credentials(api_id: str, api_hash: str) -> tuple[int, str]:
    if (
        not re.fullmatch(r"[1-9][0-9]{0,9}", api_id)
        or int(api_id) >= 2**31
        or not re.fullmatch(r"[0-9a-fA-F]{32}", api_hash)
    ):
        raise ProviderError("Invalid Telegram verifier application credentials.")
    return int(api_id), api_hash


@contextmanager
def tdlib_telegram_verifier(
    settings: TelegramAPISettings,
    *,
    credentials: Path,
    state: Path,
    files: Path,
    maximum_cache_bytes: int,
    minimum_free_bytes: int | None = None,
    cancelled: CancellationCheck | None = None,
    _application: tuple[int, str] | None = None,
) -> Iterator[TDLibTelegramVerifier]:
    """Open an empty verifier cache and a separate protected TDLib state directory."""
    if type(maximum_cache_bytes) is not int or maximum_cache_bytes <= 0:
        raise ResourceLimitExceeded("Set a positive Telegram verifier cache budget.")
    if minimum_free_bytes is not None and (
        type(minimum_free_bytes) is not int or minimum_free_bytes < 0
    ):
        raise ResourceLimitExceeded("Set a nonnegative Telegram verifier disk reserve.")
    if not _NATIVE_SESSION.acquire(blocking=False):
        raise ResourceLimitExceeded(
            "The process already has a native verification session."
        )
    client = None
    try:
        with (
            _directory(state) as state_fd,
            _directory(files) as files_fd,
            _directory(credentials) as credentials_fd,
        ):
            _exclude_cache(state_fd, files_fd)
            _exclude_cache(files_fd, state_fd)
            _exclude_cache(credentials_fd, state_fd, files_fd)
            for fd in (state_fd, files_fd):
                if not _private_directory(fd):
                    raise UnsafeStoragePath(
                        "Use owner-only native verifier directories."
                    )
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise ResourceLimitExceeded(
                        "A native verifier directory is already in use."
                    ) from None
                if os.listdir(fd):
                    raise UnsafeStoragePath(
                        "Use initially empty native verifier directories."
                    )
            client = _Client(settings.timeout)
            try:
                _authorize(
                    client,
                    settings,
                    credentials,
                    state.absolute(),
                    files.absolute(),
                    cancelled,
                    _application,
                )
                yield TDLibTelegramVerifier(
                    client,
                    settings,
                    files.absolute(),
                    state_fd,
                    files_fd,
                    credentials_fd,
                    maximum_cache_bytes,
                    minimum_free_bytes,
                )
            except BaseException as error:
                try:
                    client.close()
                except ProviderError:
                    error.add_note("The TDLib verifier did not confirm its shutdown.")
                raise
            else:
                client.close()
    finally:
        if client is None or client._closed:
            _NATIVE_SESSION.release()
