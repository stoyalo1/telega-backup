"""Validated settings for the two-bot Compose rolling capture service."""

import os
from collections.abc import Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass, field, replace
from pathlib import Path

from .archive_parts import DEFAULT_PART_SIZE
from .rolling import RollingPolicy
from .storage import StorageManager, StoragePolicy
from .storage_provider import CancellationCheck, ResourceLimitExceeded
from .telegram_api import (
    MAX_TELEGRAM_OBJECT_BYTES,
    TelegramAPISettings,
    TelegramBotAPI,
    TelegramDestinationError,
    _read_private_setting,
)
from .telegram_storage import TelegramStorageProvider
from .telegram_verifier import (
    TDLibTelegramVerifier,
    _application_credentials,
    tdlib_telegram_verifier,
)

_CACHE_HEADROOM = 8 * 1024 * 1024
_SECRETS = Path("/run/secrets")


def _limit(environment: Mapping[str, str], name: str) -> int | None:
    value = environment.get(name)
    if not value:
        return None
    if not value.isascii() or not value.isdecimal() or len(value) > 19:
        raise ResourceLimitExceeded(f"Set {name} to a nonnegative integer.")
    return int(value)


def _application_value(environment: Mapping[str, str], name: str, label: str) -> str:
    default = _SECRETS / name.lower().replace("_", "-")
    direct = environment.get(name)
    filename = environment.get(f"{name}_FILE")
    if direct:
        if filename or os.path.lexists(default):
            raise TelegramDestinationError(f"Select one source for the {label}.")
        return direct
    return _read_private_setting(Path(filename) if filename else default, label)


@dataclass(frozen=True, slots=True)
class TelegramRollingSettings:
    """Validate deployment settings without starting a native session or network I/O."""

    uploader: TelegramAPISettings
    verifier: TelegramAPISettings
    rolling: RollingPolicy
    storage: StoragePolicy
    maximum_verifier_cache_bytes: int
    documents: Path
    api_files: str
    _application: tuple[int, str] = field(repr=False)

    @classmethod
    def from_environment(
        cls, environment: Mapping[str, str]
    ) -> "TelegramRollingSettings":
        uploader = TelegramAPISettings.from_environment(environment)
        token = environment.get("TELEGRAM_VERIFIER_BOT_TOKEN")
        token_file = environment.get("TELEGRAM_VERIFIER_BOT_TOKEN_FILE")
        if environment.get("TELEGA_TELEGRAM_VERIFIER_CONFLICT") or (
            token and token_file
        ):
            raise TelegramDestinationError(
                "Select one source for the verifier credential."
            )
        if token_file:
            token = _read_private_setting(Path(token_file), "verifier bot credential")
        if not token:
            raise TelegramDestinationError(
                "Configure the separate verifier bot credential."
            )
        verifier = replace(uploader, bot_token=token, upload_mode="multipart")
        if verifier.bot_id == uploader.bot_id:
            raise TelegramDestinationError("Configure two distinct Telegram bots.")

        part = _limit(environment, "TELEGA_ROLLING_PART_BYTES")
        count = _limit(environment, "TELEGA_ROLLING_MAX_PARTS")
        staging = _limit(environment, "TELEGA_ROLLING_STAGING_BYTES")
        cache = _limit(environment, "TELEGA_VERIFIER_CACHE_BYTES")
        reserve = _limit(environment, "TELEGA_ROLLING_MINIMUM_FREE_BYTES")
        rolling = RollingPolicy(
            part_size=DEFAULT_PART_SIZE if part is None else part,
            maximum_parts=3 if count is None else count,
            maximum_buffer_bytes=staging,
        )
        if rolling.part_size > MAX_TELEGRAM_OBJECT_BYTES:
            raise ResourceLimitExceeded(
                "The part limit exceeds the Telegram document limit."
            )
        required = rolling.part_size + _CACHE_HEADROOM
        if cache is not None and cache < required:
            raise ResourceLimitExceeded(
                "Allow one full part and 8 MiB of verifier headroom."
            )
        return cls(
            uploader,
            verifier,
            rolling,
            StoragePolicy(
                staging_directory=Path("/staging"), minimum_free_bytes=reserve
            ),
            required if cache is None else cache,
            Path(environment.get("TELEGA_TELEGRAM_CACHE_DIR", "/telegram/documents")),
            environment.get("TELEGA_TELEGRAM_API_FILES_DIR", "/telegram/files"),
            _application_credentials(
                _application_value(environment, "TELEGRAM_API_ID", "API ID"),
                _application_value(environment, "TELEGRAM_API_HASH", "API hash"),
            ),
        )

    def provider(self, storage: StorageManager) -> TelegramStorageProvider:
        return TelegramStorageProvider(
            TelegramBotAPI(self.uploader),
            cache_directory=self.documents,
            staging_directory=Path("/staging"),
            api_files_directory=self.api_files,
            storage=storage,
        )

    def open_verifier(
        self,
        *,
        credentials: Path = _SECRETS,
        state: Path = Path("/verify-state"),
        files: Path = Path("/verify-files"),
        cancelled: CancellationCheck | None = None,
    ) -> AbstractContextManager[TDLibTelegramVerifier]:
        return tdlib_telegram_verifier(
            self.verifier,
            credentials=credentials,
            state=state,
            files=files,
            maximum_cache_bytes=self.maximum_verifier_cache_bytes,
            minimum_free_bytes=self.storage.minimum_free_bytes,
            cancelled=cancelled,
            _application=self._application,
        )
