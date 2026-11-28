"""Application logging and a minimal, shareable view of recent records."""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from io import TextIOWrapper
from logging.handlers import RotatingFileHandler
from pathlib import Path
from threading import RLock
from typing import Literal, TextIO, TypedDict

from .redaction import Redactor, application_redactor

LOGGER_NAME = "telega_backup"
LOG_FILENAME = "telega-backup.log"
_APPLICATION = "telega-backup"
_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
_CONFIGURATION_LOCK = RLock()
_CONTEXT_FIELDS = ("job_id", "component")
_CONTROL_ESCAPE = {
    **{code: f"\\x{code:02x}" for code in (*range(32), 127)},
    ord("\n"): r"\n",
    ord("\r"): r"\r",
    ord("\t"): r"\t",
}
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z"
)
_TAIL_BYTES = 64 * 1024
_RECENT_LIMIT = 10


@dataclass(frozen=True)
class LoggingSettings:
    level: str = "INFO"
    output_format: str = "human"
    directory: Path | None = None
    max_bytes: int = 10 * 1024 * 1024
    backup_count: int = 5

    def __post_init__(self) -> None:
        level = self.level.strip().upper()
        output_format = self.output_format.strip().lower()
        if level not in _LEVELS:
            raise ValueError(f"Log level must be one of {', '.join(_LEVELS)}.")
        if output_format not in ("human", "json"):
            raise ValueError("Log format must be human or json.")
        if self.max_bytes < 1 or self.backup_count < 1:
            raise ValueError("Log rotation size and backup count must be positive.")
        object.__setattr__(self, "level", level)
        object.__setattr__(self, "output_format", output_format)

    @classmethod
    def from_environment(cls, environment: Mapping[str, str]) -> LoggingSettings:
        directory = environment.get("TELEGA_BACKUP_LOG_DIR")
        return cls(
            level=environment.get("TELEGA_BACKUP_LOG_LEVEL", "INFO"),
            output_format=environment.get("TELEGA_BACKUP_LOG_FORMAT", "human"),
            directory=Path(directory) if directory else None,
        )


class _Formatter(logging.Formatter):
    def __init__(self, output_format: str, redactor: Redactor) -> None:
        super().__init__()
        self._output_format = output_format
        self._redactor = redactor

    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.fromtimestamp(record.created, UTC)
        fields = {
            "timestamp": timestamp.isoformat(timespec="milliseconds").replace(
                "+00:00", "Z"
            ),
            "level": self._redactor.redact(record.levelname),
            "application": _APPLICATION,
            "message": self._redactor.redact(record.getMessage()),
        }
        for key in _CONTEXT_FIELDS:
            value = getattr(record, key, None)
            if value is not None:
                fields[key] = self._redactor.redact(str(value))
        exception = (
            self.formatException(record.exc_info)
            if record.exc_info
            else record.exc_text
        )
        if exception:
            fields["exception"] = self._redactor.redact(exception)
        if record.stack_info:
            fields["stack"] = self._redactor.redact(record.stack_info)
        if self._output_format == "json":
            return json.dumps(fields)
        prefix = " ".join(fields[key] for key in ("timestamp", "level", "application"))
        suffix = [
            f"{key}={value.translate(_CONTROL_ESCAPE)}"
            for key, value in fields.items()
            if key in (*_CONTEXT_FIELDS, "exception", "stack")
        ]
        return " ".join((prefix, fields["message"].translate(_CONTROL_ESCAPE), *suffix))


class _RedactionFilter(logging.Filter):
    def __init__(self, formatter: _Formatter) -> None:
        super().__init__()
        self._formatter = formatter

    def filter(self, record: logging.LogRecord) -> logging.LogRecord:
        try:
            message = self._formatter.format(record)
        except Exception:
            timestamp = record.created
            record = logging.LogRecord(
                LOGGER_NAME,
                logging.WARNING,
                "",
                0,
                "Telega Backup could not format a log record.",
                (),
                None,
            )
            record.created = timestamp
            message = self._formatter.format(record)
        # Python 3.12 filters can replace the record before the sink emits it.
        return logging.LogRecord(LOGGER_NAME, record.levelno, "", 0, message, (), None)


class _ConsoleHandler(logging.StreamHandler):
    def handleError(self, record: logging.LogRecord) -> None:
        # The stdlib fallback prints the original message and arguments.
        try:
            self.stream.write("Telega Backup could not write a console log record.\n")
            self.flush()
        except (OSError, ValueError):
            pass


def _open_private_log(path: str | Path, flags: int) -> int:
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
        ):
            raise PermissionError(
                "Expected a private, owner-only application log file."
            )
    except BaseException:
        os.close(fd)
        raise
    return fd


def _warn_persistent_failure(console: logging.Handler, error_name: str) -> None:
    console.handle(
        logging.LogRecord(
            LOGGER_NAME,
            logging.WARNING,
            "",
            0,
            "Persistent logging is unavailable (%s). Console logging remains active.",
            (error_name,),
            None,
        )
    )


class _PersistentHandler(RotatingFileHandler):
    def __init__(
        self, directory: Path, settings: LoggingSettings, console: logging.Handler
    ) -> None:
        self.error: str | None = None
        self._console = console
        super().__init__(
            directory / LOG_FILENAME,
            maxBytes=settings.max_bytes,
            backupCount=settings.backup_count,
            encoding="utf-8",
            errors="backslashreplace",
        )

    def _open(self) -> TextIOWrapper:
        return open(
            self.baseFilename,
            "a",
            encoding="utf-8",
            errors="backslashreplace",
            opener=_open_private_log,
        )

    def emit(self, record: logging.LogRecord) -> None:
        if self.error is None:
            super().emit(record)

    def handleError(self, record: logging.LogRecord) -> None:
        self.error = type(sys.exception()).__name__
        _warn_persistent_failure(self._console, self.error)


@dataclass(frozen=True)
class LoggingState:
    settings: LoggingSettings
    logger: logging.Logger
    _persistent: _PersistentHandler | None
    _startup_error: str | None

    @property
    def persistent_error(self) -> str | None:
        return self._persistent.error if self._persistent else self._startup_error

    @property
    def persistent_status(self) -> Literal["disabled", "active", "unavailable"]:
        if self.settings.directory is None:
            return "disabled"
        return "unavailable" if self.persistent_error else "active"


def configure_logging(
    settings: LoggingSettings,
    *,
    stream: TextIO | None = None,
    redactor: Redactor = application_redactor,
) -> LoggingState:
    """Configure the application logger once at process startup or on reconfiguration."""
    with _CONFIGURATION_LOCK:
        logger = logging.getLogger(LOGGER_NAME)
        console = _ConsoleHandler(stream)
        redaction = _RedactionFilter(_Formatter(settings.output_format, redactor))
        console.addFilter(redaction)
        previous_handlers = tuple(logger.handlers)
        for handler in previous_handlers:
            logger.removeHandler(handler)
        logger.propagate = False
        logger.setLevel(settings.level)
        logger.addHandler(console)
        for handler in previous_handlers:
            try:
                handler.close()
            except (OSError, ValueError) as error:
                _warn_persistent_failure(console, type(error).__name__)

        persistent = None
        error_name = None
        if (directory := settings.directory) is not None:
            try:
                directory.mkdir(parents=True, mode=0o700, exist_ok=True)
                persistent = _PersistentHandler(directory, settings, console)
            except (OSError, ValueError) as error:
                error_name = type(error).__name__
                _warn_persistent_failure(console, error_name)
            else:
                persistent.addFilter(redaction)
                logger.addHandler(persistent)
        return LoggingState(settings, logger, persistent, error_name)


class RecentLogEntry(TypedDict):
    timestamp: str
    level: str


def _read_log_lines(path: Path) -> list[bytes]:
    try:
        with open(path, "rb", opener=_open_private_log) as log:
            start = max(0, log.seek(0, os.SEEK_END) - _TAIL_BYTES)
            log.seek(start)
            data = log.read(_TAIL_BYTES)
    except (OSError, ValueError):
        return []
    lines = data.split(b"\n")
    # Drop a possibly partial leading record and the last unterminated record.
    return lines[bool(start) : -1]


def _entry_metadata(line: bytes) -> RecentLogEntry | None:
    if line.startswith(b"{"):
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            return None
        if not isinstance(record, dict) or record.get("application") != _APPLICATION:
            return None
        timestamp, level = record.get("timestamp"), record.get("level")
    else:
        prefix = line.decode("utf-8", errors="replace").split(" ", 3)
        if len(prefix) != 4 or prefix[2] != _APPLICATION:
            return None
        timestamp, level = prefix[:2]
    if (
        isinstance(timestamp, str)
        and _TIMESTAMP.fullmatch(timestamp)
        and isinstance(level, str)
        and level in _LEVELS
    ):
        return {"timestamp": timestamp, "level": level}
    return None


def recent_log_entries(directory: Path | None) -> list[RecentLogEntry]:
    """Read up to ten entries from the active log and its latest rotation."""
    if directory is None:
        return []
    entries: list[RecentLogEntry] = []
    for name in (LOG_FILENAME, f"{LOG_FILENAME}.1"):
        for line in reversed(_read_log_lines(directory / name)):
            if (entry := _entry_metadata(line)) is not None:
                entries.append(entry)
                if len(entries) == _RECENT_LIMIT:
                    return entries[::-1]
    return entries[::-1]
