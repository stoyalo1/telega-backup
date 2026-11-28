"""Durable, owner-locked transfer records for rolling snapshot capture."""

import fcntl
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import BinaryIO, Self
from uuid import UUID, uuid4

from .archive_parts import _new_file, _part_name, _same_version, _sync_file
from .catalog import CatalogObject, _fields, _json_bytes, _uuid, _version
from .local_storage import _object_parent, _private_child, _private_file
from .manifests import (
    ArchiveIntegrity,
    PartId,
    SnapshotIdentity,
    _load_json,
    _timestamp,
)
from .snapshot import _INDEX, _MANIFEST, _METADATA_LIMIT, _SIGNATURE
from .snapshot_transfer import _provider_failures
from .storage import (
    StagingLayout,
    StorageManager,
    _directory,
    _fd_path,
    _has_marker,
    _initialize_directory,
    _is_id,
    _marker,
    _mount_id,
    _owned_job,
    _private_directory,
    check_space,
)
from .storage_provider import (
    IntegrityError,
    MetadataObject,
    ObjectId,
    ObjectNotFound,
    ObjectSpec,
    ResourceLimitExceeded,
    TransferUncertain,
    UnsafeStoragePath,
    metadata_object_id,
)

_MAX_RECORD_BYTES = 16 * 1024
_MAX_OBJECTS = _METADATA_LIMIT // 256 + 3
_MARKER = ".transfer-owner"
_LOCK = ".transfer-lock"
_HEAD = "transfer.json"
_RECORDS = "objects"
_SEALED = "sealed"
_NAMES = {
    MetadataObject.INDEX: _INDEX,
    MetadataObject.SIGNATURE: _SIGNATURE,
    MetadataObject.MANIFEST: _MANIFEST,
}


class RollingPhase(StrEnum):
    CAPTURING = "capturing"
    ABANDONED = "abandoned"
    SEALED = "sealed"
    VERIFIED = "independently_verified"
    PUBLISHED = "snapshot_published"
    CATALOG_PENDING = "catalog_pending"
    COMPLETE = "catalog_published"


class RollingObjectState(StrEnum):
    ATTEMPTING = "attempting"
    UNCERTAIN = "uncertain"
    REJECTED = "rejected"
    ACKNOWLEDGED = "acknowledged"
    VERIFIED = "independently_verified"


@dataclass(frozen=True, slots=True)
class RollingObject:
    """An exact version 1 part or one of its three signed envelope objects."""

    spec: ObjectSpec
    component: UUID | None = None
    archive: UUID | None = None
    metadata: MetadataObject | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.spec, ObjectSpec) or not isinstance(
            self.spec.integrity, ArchiveIntegrity
        ):
            raise IntegrityError("Invalid rolling object specification.")
        identifier = self.spec.object_id
        if not isinstance(identifier, UUID):
            raise IntegrityError("Invalid rolling object identity.")
        if self.metadata is not None:
            valid = (
                isinstance(self.metadata, MetadataObject)
                and identifier.version == 5
                and self.component is None
                and self.archive is None
            )
        else:
            valid = (
                identifier.version == 4
                and isinstance(self.component, UUID)
                and self.component.version == 4
                and isinstance(self.archive, UUID)
                and self.archive.version == 4
            )
        if not valid:
            raise IntegrityError("Invalid rolling object identity or role.")

    @property
    def path(self) -> tuple[str, ...]:
        if self.metadata is not None:
            return (_NAMES[self.metadata],)
        return (
            str(self.component),
            str(self.archive),
            _part_name(PartId(self.spec.object_id)),
        )

    def require_identity(self, identity: SnapshotIdentity) -> None:
        if self.metadata is not None and self.spec.object_id != metadata_object_id(
            identity, self.metadata
        ):
            raise IntegrityError(
                "A rolling metadata object belongs to another snapshot."
            )

    def to_dict(self) -> dict[str, object]:
        return {
            "object_id": str(self.spec.object_id),
            "integrity": self.spec.integrity.to_dict(),
            "component": str(self.component) if self.component else None,
            "archive": str(self.archive) if self.archive else None,
            "metadata": self.metadata.value if self.metadata else None,
        }

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _fields(
            value, "object_id", "integrity", "component", "archive", "metadata"
        )
        metadata = fields["metadata"]
        return cls(
            ObjectSpec(
                ObjectId(_uuid(fields["object_id"], (4, 5))),
                ArchiveIntegrity.from_dict(
                    _fields(fields["integrity"], "size_bytes", "sha256")
                ),
            ),
            _uuid(fields["component"], (4,))
            if fields["component"] is not None
            else None,
            _uuid(fields["archive"], (4,)) if fields["archive"] is not None else None,
            MetadataObject(str(metadata)) if metadata is not None else None,
        )


@dataclass(frozen=True, slots=True)
class RollingObjectRecord:
    item: RollingObject
    attempt: UUID
    state: RollingObjectState
    receipt: CatalogObject | None = None
    verification_origin: UUID | None = None
    verified_at: datetime | None = None
    released: bool = False

    def __post_init__(self) -> None:
        if self.receipt is not None and self.receipt.spec != self.item.spec:
            raise IntegrityError(
                "The rolling receipt differs from the recorded object."
            )
        acknowledged = self.state in (
            RollingObjectState.ACKNOWLEDGED,
            RollingObjectState.VERIFIED,
        )
        if acknowledged != (self.receipt is not None):
            raise IntegrityError("The upload state is inconsistent with the receipt.")
        verified = self.state is RollingObjectState.VERIFIED
        if (
            verified != (self.verification_origin is not None)
            or verified != (self.verified_at is not None)
            or (self.released and (not verified or self.item.metadata is not None))
        ):
            raise IntegrityError(
                "Invalid verification or cleanup state in the transfer journal."
            )

    def to_dict(self) -> dict[str, object]:
        return {
            "format_version": 1,
            "object": self.item.to_dict(),
            "attempt": str(self.attempt),
            "state": self.state.value,
            "receipt": self.receipt.to_dict() if self.receipt else None,
            "verification_origin": str(self.verification_origin)
            if self.verification_origin
            else None,
            "verified_at": self.verified_at.isoformat().replace("+00:00", "Z")
            if self.verified_at
            else None,
            "released": self.released,
        }

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _fields(
            value,
            "format_version",
            "object",
            "attempt",
            "state",
            "receipt",
            "verification_origin",
            "verified_at",
            "released",
        )
        _version(fields["format_version"])
        if type(fields["released"]) is not bool:
            raise IntegrityError("Invalid rolling cleanup state.")
        return cls(
            RollingObject.from_dict(fields["object"]),
            _uuid(fields["attempt"], (4,)),
            RollingObjectState(str(fields["state"])),
            CatalogObject.from_dict(fields["receipt"])
            if fields["receipt"] is not None
            else None,
            _uuid(fields["verification_origin"], (4, 5))
            if fields["verification_origin"] is not None
            else None,
            _timestamp(fields["verified_at"], "verified_at")
            if fields["verified_at"] is not None
            else None,
            fields["released"],
        )

    def verified(self, receipt: CatalogObject, origin: UUID) -> Self:
        return replace(
            self,
            state=RollingObjectState.VERIFIED,
            receipt=receipt,
            verification_origin=origin,
            verified_at=datetime.now(UTC),
        )


@dataclass(frozen=True, slots=True)
class RollingTransfer:
    identity: SnapshotIdentity
    upload_origin: UUID
    phase: RollingPhase
    staging_job: str | None = None
    catalog: CatalogObject | None = None

    def __post_init__(self) -> None:
        if (self.phase is RollingPhase.COMPLETE) != (self.catalog is not None):
            raise IntegrityError(
                "The rolling catalog publication state is inconsistent."
            )

    def to_dict(self) -> dict[str, object]:
        return {
            "format_version": 1,
            "identity": self.identity.to_dict(),
            "upload_origin": str(self.upload_origin),
            "phase": self.phase.value,
            "staging_job": self.staging_job,
            "catalog": self.catalog.to_dict() if self.catalog else None,
        }

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _fields(
            value,
            "format_version",
            "identity",
            "upload_origin",
            "phase",
            "staging_job",
            "catalog",
        )
        _version(fields["format_version"])
        stage = fields["staging_job"]
        if stage is not None and (
            not isinstance(stage, str)
            or not stage.startswith("job-")
            or not _is_id(stage[4:])
        ):
            raise IntegrityError("Invalid rolling staging job reference.")
        return cls(
            SnapshotIdentity.from_dict(
                _fields(fields["identity"], "repository_id", "server_id", "snapshot_id")
            ),
            _uuid(fields["upload_origin"], (4, 5)),
            RollingPhase(str(fields["phase"])),
            stage,
            CatalogObject.from_dict(fields["catalog"])
            if fields["catalog"] is not None
            else None,
        )


class _TransferJournal:
    def __init__(
        self, path: Path, root: int, records: int, storage: StorageManager
    ) -> None:
        self.path = path
        self.root = root
        self._records = records
        self.storage = storage

    @classmethod
    @contextmanager
    def open(
        cls,
        workspace: Path,
        identity: SnapshotIdentity,
        storage: StorageManager,
        *,
        start_origin: UUID | None = None,
    ) -> Iterator[Self]:
        if not isinstance(identity, SnapshotIdentity):
            raise IntegrityError("Supply the exact rolling snapshot identity.")
        name = str(identity.snapshot_id)
        workspace = workspace.absolute()
        with _provider_failures(), _directory(workspace) as parent:
            if not _private_directory(parent):
                raise UnsafeStoragePath("Use an existing owner-only rolling workspace.")
            if start_origin is not None:
                with _initialize_directory(parent, name, _MARKER):
                    pass
            with _private_child(parent, name) as root:
                if not _has_marker(root, _MARKER, _marker(parent, root)):
                    raise UnsafeStoragePath(
                        "The rolling journal ownership marker is invalid."
                    )
                with (
                    _journal_lock(root),
                    _private_child(
                        root, _RECORDS, create=start_origin is not None
                    ) as records,
                ):
                    journal = cls(workspace / name, root, records, storage)
                    if start_origin is not None:
                        journal.set_head(
                            RollingTransfer(
                                identity, start_origin, RollingPhase.CAPTURING
                            )
                        )
                    else:
                        # A visible receipt after process termination must be made durable
                        # before it can authorize cleanup.
                        os.fsync(records)
                        os.fsync(root)
                    if journal.head().identity != identity:
                        raise IntegrityError(
                            "The rolling journal belongs to a different snapshot."
                        )
                    yield journal

    def head(self) -> RollingTransfer:
        return RollingTransfer.from_dict(self._read(self.root, _HEAD))

    def set_head(self, head: RollingTransfer) -> None:
        self._write(self.root, _HEAD, head.to_dict())

    def part(self, identifier: ObjectId) -> RollingObjectRecord | None:
        try:
            record = RollingObjectRecord.from_dict(
                self._read(self._records, f"{identifier}.json")
            )
        except FileNotFoundError:
            return None
        if record.item.spec.object_id != identifier:
            raise IntegrityError("A rolling record has the wrong object identity.")
        return record

    def parts(self) -> Iterator[RollingObjectRecord]:
        count = 0
        with os.scandir(self._records) as entries:
            for entry in entries:
                if not entry.name.endswith(".json"):
                    continue
                count += 1
                if count > _MAX_OBJECTS:
                    raise ResourceLimitExceeded(
                        "The rolling journal contains too many objects."
                    )
                identifier = ObjectId(_uuid(entry.name[:-5], (4, 5)))
                record = self.part(identifier)
                if record is None:
                    raise IntegrityError(
                        "The rolling journal changed during inspection."
                    )
                yield record

    def set_part(self, record: RollingObjectRecord) -> None:
        self._write(
            self._records, f"{record.item.spec.object_id}.json", record.to_dict()
        )

    @contextmanager
    def payload(
        self, *, allow_abandoned: bool = False
    ) -> Iterator[tuple[int, int | None]]:
        try:
            os.stat(_SEALED, dir_fd=self.root, follow_symlinks=False)
        except FileNotFoundError:
            if not allow_abandoned:
                raise ObjectNotFound(
                    "There is no sealed rolling snapshot. Start a new capture identity."
                ) from None
            name = self.head().staging_job
            base = self.storage.policy.staging_directory or self.path
            with _directory(base) as fd, self.storage._root(fd, create=False) as root:
                if root is None or name is None:
                    raise ObjectNotFound("There is no recorded rolling staging job.")
                with _owned_job(root, name) as (job, layout):
                    if layout is not StagingLayout.ROLLING:
                        raise UnsafeStoragePath(
                            "The recorded staging job has the wrong layout."
                        )
                    try:
                        fcntl.flock(job, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        raise TransferUncertain(
                            "The rolling staging job is active."
                        ) from None
                    with _private_child(job, "payload") as payload:
                        yield payload, root
        else:
            with _private_child(self.root, _SEALED) as sealed:
                yield sealed, None

    def _read(self, parent: int, name: str) -> object:
        with _private_file(parent, name) as stream:
            before = os.fstat(stream.fileno())
            data = stream.read(_MAX_RECORD_BYTES + 1)
            if len(data) > _MAX_RECORD_BYTES or not _same_version(
                before, os.fstat(stream.fileno())
            ):
                raise IntegrityError(
                    "A rolling journal record is oversized or changed."
                )
        try:
            return _load_json(data.decode("utf-8"))
        except (ValueError, RecursionError):
            raise IntegrityError("Invalid rolling journal metadata.") from None

    def _write(self, parent: int, name: str, fields: dict[str, object]) -> None:
        data = _json_bytes(fields, limit=_MAX_RECORD_BYTES)
        check_space(parent, len(data), minimum=self.storage.policy.minimum_free_bytes)
        temporary = f".pending-{uuid4()}"
        with _new_file(_fd_path(parent) / temporary) as stream:
            try:
                stream.write(data)
                _sync_file(stream)
                os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
                os.fsync(parent)
            finally:
                # A forced kill may leave an owner-only temporary record for inspection.
                try:
                    os.unlink(temporary, dir_fd=parent)
                except FileNotFoundError:
                    pass


@contextmanager
def _journal_lock(root: int) -> Iterator[None]:
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(_LOCK, flags, 0o600, dir_fd=root)
    try:
        attributes = os.fstat(fd)
        if (
            not stat.S_ISREG(attributes.st_mode)
            or attributes.st_uid != os.geteuid()
            or stat.S_IMODE(attributes.st_mode) != 0o600
            or attributes.st_nlink != 1
            or _mount_id(fd) != _mount_id(root)
        ):
            raise UnsafeStoragePath("The rolling journal lock is unsafe.")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise TransferUncertain(
                "Another process holds the rolling journal lock."
            ) from None
        yield
    finally:
        os.close(fd)


@contextmanager
def _stored_file(payload: int, item: RollingObject) -> Iterator[tuple[int, BinaryIO]]:
    with (
        _object_parent(payload, item.path) as parent,
        _private_file(parent, item.path[-1]) as stream,
    ):
        yield parent, stream
