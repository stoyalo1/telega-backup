"""Durable intent and acknowledgement records for one catalog writer."""

import fcntl
import os
import re
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Self

from .archive import _fd_path
from .archive_parts import _new_file, _same_version, _sync_file
from .catalog import (
    MAX_CATALOG_PACKAGE_BYTES,
    CatalogCheckpoint,
    CatalogConflict,
    CatalogObject,
    CatalogScope,
    _fields,
    _json_bytes,
    _uuid,
    _version,
)
from .errors import ArchiveError
from .manifests import ArchiveIntegrity, _load_json
from .snapshot_transfer import _provider_failures
from .storage import StorageManager, _directory, _mount_id, _node, _private_directory
from .storage_provider import (
    IntegrityError,
    ObjectId,
    ObjectSpec,
    TransferUncertain,
    UnsafeStoragePath,
)

_LOCK = ".catalog-writer.lock"
_PENDING = "catalog-pending.json"
_RECEIPT = re.compile(r"catalog-([0-9]{10})\.json")
_RECORD_BYTES = 16 * 1024


class CatalogWriterBusy(CatalogConflict):
    """A different process holds the authoritative catalog journal lock."""


class CatalogPublicationUncertain(TransferUncertain):
    """An unresolved upload intent must be reconciled before publishing again."""

    def __init__(self, reference: CatalogObject | None = None) -> None:
        self.reference = reference
        super().__init__(
            "A catalog upload needs reconciliation. Keep the journal and do not resend it."
        )


@dataclass(frozen=True, slots=True)
class _Record:
    checkpoint: CatalogCheckpoint
    spec: ObjectSpec
    reference: CatalogObject | None = None

    def __post_init__(self) -> None:
        if (
            self.spec.object_id.version != 4
            or self.spec.integrity.size_bytes > MAX_CATALOG_PACKAGE_BYTES
        ):
            raise IntegrityError("Invalid catalog journal package reference.")
        if self.reference is not None and self.reference.spec != self.spec:
            raise IntegrityError(
                "The catalog acknowledgement differs from its recorded upload intent."
            )

    def to_dict(self) -> dict[str, object]:
        return {
            "format_version": 1,
            "checkpoint": self.checkpoint.to_dict(),
            "package": {
                "object_id": str(self.spec.object_id),
                **self.spec.integrity.to_dict(),
            },
            "reference": self.reference.to_dict() if self.reference else None,
        }

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _fields(value, "format_version", "checkpoint", "package", "reference")
        _version(fields["format_version"])
        package = _fields(fields["package"], "object_id", "size_bytes", "sha256")
        reference = fields["reference"]
        return cls(
            CatalogCheckpoint.from_dict(fields["checkpoint"]),
            ObjectSpec(
                ObjectId(_uuid(package["object_id"], (4,))),
                ArchiveIntegrity.from_dict(package),
            ),
            CatalogObject.from_dict(reference) if reference is not None else None,
        )


class _Journal:
    def __init__(
        self,
        path: Path,
        root: int,
        scope: CatalogScope,
        storage: StorageManager,
        location_guard: Callable[[int, int, int | None], None] | None,
    ) -> None:
        self._path = path
        self._root = root
        self._scope = scope
        self._storage = storage
        self._location_guard = location_guard

    @classmethod
    @contextmanager
    def acquire(
        cls,
        path: Path,
        scope: CatalogScope,
        storage: StorageManager,
        location_guard: Callable[[int, int, int | None], None] | None = None,
    ) -> Iterator[Self]:
        with _provider_failures(), _directory(path) as root:
            if location_guard is not None:
                location_guard(root, root, None)
            if not _private_directory(root):
                raise UnsafeStoragePath(
                    "Use an existing owner-only catalog journal directory."
                )
            flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
            fd = os.open(_LOCK, flags, 0o600, dir_fd=root)
            try:
                state = os.fstat(fd)
                if (
                    not stat.S_ISREG(state.st_mode)
                    or state.st_nlink != 1
                    or stat.S_IMODE(state.st_mode) != 0o600
                    or state.st_uid != os.geteuid()
                    or _mount_id(fd) != _mount_id(root)
                ):
                    raise UnsafeStoragePath("Unsafe catalog journal lock file.")
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise CatalogWriterBusy(
                        "Another catalog writer holds the journal lock."
                    ) from None
                yield cls(path, root, scope, storage, location_guard)
            finally:
                os.close(fd)

    def records(self) -> tuple[_Record | None, _Record | None]:
        latest = 0
        with os.scandir(self._root) as entries:
            for entry in entries:
                match = _RECEIPT.fullmatch(entry.name)
                if match is not None:
                    latest = max(latest, int(match[1]))
        head = self._read(f"catalog-{latest:010d}.json") if latest else None
        if latest and (
            head is None
            or head.reference is None
            or head.checkpoint.generation != latest
        ):
            raise IntegrityError("The catalog acknowledgement journal is invalid.")
        pending = self._read(_PENDING)
        if pending is not None and pending.reference is not None:
            raise IntegrityError("The catalog upload intent is invalid.")
        if pending is not None and head is not None:
            if (pending.spec, pending.checkpoint) == (head.spec, head.checkpoint):
                # A completed acknowledgement may survive interruption before intent cleanup.
                os.fsync(self._root)
                self.clear(pending)
                pending = None
            elif pending.checkpoint.generation != head.checkpoint.generation + 1:
                raise CatalogConflict(
                    "Journal history conflicts with the pending catalog generation."
                )
        return head, pending

    def start(self, intent: _Record) -> None:
        self._write(_PENDING, intent)

    def commit(self, intent: _Record, reference: CatalogObject) -> None:
        receipt = replace(intent, reference=reference)
        self._write(f"catalog-{intent.checkpoint.generation:010d}.json", receipt)
        self.clear(intent)

    def clear(self, intent: _Record) -> None:
        if self._read(_PENDING) != intent:
            raise CatalogConflict("The catalog upload intent changed.")
        os.unlink(_PENDING, dir_fd=self._root)
        os.fsync(self._root)

    def _write(self, name: str, record: _Record) -> None:
        data = _json_bytes(record.to_dict())
        if len(data) > _RECORD_BYTES:
            raise IntegrityError("The catalog journal record is too large.")
        with self._storage.job(
            self._path / name,
            check_location=self._check_location,
        ) as job:
            job.preflight(len(data))
            with _new_file(job.path) as stream:
                job.write(stream, data)
                _sync_file(stream)
            job.publish()

    def _check_location(self, parent: int, staging: int, registry: int | None) -> None:
        if not os.path.samestat(os.fstat(parent), os.fstat(self._root)):
            raise UnsafeStoragePath("The catalog journal directory changed.")
        if self._location_guard is not None:
            self._location_guard(parent, staging, registry)

    def _read(self, name: str) -> _Record | None:
        try:
            with _node(self._root, name, _mount_id(self._root)) as (node, state):
                if (
                    not stat.S_ISREG(state.st_mode)
                    or state.st_uid != os.geteuid()
                    or state.st_nlink != 1
                    or stat.S_IMODE(state.st_mode) != 0o600
                    or not 0 < state.st_size <= _RECORD_BYTES
                ):
                    raise IntegrityError(
                        "The catalog journal record has an invalid size, type or permissions."
                    )
                with os.fdopen(
                    os.open(_fd_path(node), os.O_RDONLY | os.O_NONBLOCK), "rb"
                ) as stream:
                    data = stream.read(_RECORD_BYTES + 1)
                    if len(data) != state.st_size or not _same_version(
                        state, os.fstat(stream.fileno())
                    ):
                        raise IntegrityError(
                            "The catalog journal changed while being read."
                        )
        except FileNotFoundError:
            return None
        except ArchiveError as error:
            if isinstance(error, IntegrityError):
                raise
            raise UnsafeStoragePath("Unsafe catalog journal file.") from None
        try:
            record = _Record.from_dict(_load_json(data.decode("utf-8")))
        except (ValueError, TypeError, RecursionError):
            raise IntegrityError("The catalog journal record is malformed.") from None
        if record.checkpoint.scope != self._scope:
            raise CatalogConflict("The catalog journal belongs to a different scope.")
        return record
