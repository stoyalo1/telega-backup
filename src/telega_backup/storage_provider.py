"""Provider-neutral transfers of immutable objects in signed snapshots."""

from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import BinaryIO, NewType, Protocol
from uuid import UUID, uuid5

from .errors import ArchiveError, PublicationUncertain
from .manifests import (
    ArchiveIntegrity,
    RepositoryId,
    ServerId,
    SnapshotIdentity,
    TransportIndex,
)

ObjectId = NewType("ObjectId", UUID)


class ProviderError(ArchiveError):
    """A storage provider operation failed."""


class ObjectNotFound(ProviderError):
    """The requested snapshot or object is absent."""


class AlreadyExists(ProviderError):
    """An immutable destination already exists."""


class IntegrityError(ProviderError):
    """An object, signature or snapshot failed verification."""


class UnsafeStoragePath(ProviderError):
    """A storage path has an unsafe type, ownership, mode or mount."""


class ResourceLimitExceeded(ProviderError):
    """A resource limit, disk shortage or quota prevented a transfer."""


class TransferCancelled(ProviderError):
    """The caller cancelled the transfer."""


class TransferUncertain(PublicationUncertain, ProviderError):
    """Publication may be visible and needs reconciliation."""


@dataclass(frozen=True, slots=True)
class ProviderCapabilities:
    directory_listing: bool
    atomic_snapshot_publication: bool
    object_deletion: bool
    resumable_transfers: bool


class MetadataObject(StrEnum):
    INDEX = "transport-index"
    SIGNATURE = "transport-signature"
    MANIFEST = "encrypted-manifest"


def metadata_object_id(identity: SnapshotIdentity, kind: MetadataObject) -> ObjectId:
    """Assign stable opaque names to the fixed metadata objects within a snapshot."""
    return ObjectId(uuid5(identity.snapshot_id, f"telega-backup/v1/{kind}"))


@dataclass(frozen=True, slots=True)
class SnapshotEnvelope:
    """Exact version 1 metadata bytes, authenticated with independent trust keys."""

    index: bytes
    signature: bytes
    encrypted_manifest: bytes

    def __post_init__(self) -> None:
        if any(
            type(data) is not bytes
            for data in (self.index, self.signature, self.encrypted_manifest)
        ):
            raise IntegrityError(
                "A snapshot envelope requires immutable metadata bytes."
            )


@dataclass(frozen=True, slots=True)
class ObjectSpec:
    object_id: ObjectId
    integrity: ArchiveIntegrity


class TransferState(StrEnum):
    UPLOADING = "uploading"
    DOWNLOADING = "downloading"
    VERIFYING = "verifying"
    VERIFIED = "verified"
    COMPLETE = "complete"
    CANCELLED = "cancelled"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


@dataclass(frozen=True, slots=True)
class TransferProgress:
    identity: SnapshotIdentity
    state: TransferState
    bytes_processed: int
    total_bytes: int
    object_id: ObjectId | None = None


ProgressCallback = Callable[[TransferProgress], None]
CancellationCheck = Callable[[], bool]


class SnapshotUpload(Protocol):
    @property
    def state(self) -> TransferState: ...

    def upload_object(self, object_id: ObjectId, source: BinaryIO) -> ArchiveIntegrity:
        """Stream a required object from source's current position through EOF."""
        ...

    def publish(self) -> TransportIndex:
        """Verify stored data independently and make this snapshot discoverable."""
        ...


class SnapshotDownload(Protocol):
    @property
    def index(self) -> TransportIndex: ...

    @property
    def envelope(self) -> SnapshotEnvelope: ...

    @property
    def objects(self) -> tuple[ObjectSpec, ...]: ...

    def download_object(
        self, object_id: ObjectId
    ) -> AbstractContextManager[Iterator[bytes]]:
        """Provide provisional chunks that verify after complete consumption."""
        ...


class StorageProvider(Protocol):
    @property
    def capabilities(self) -> ProviderCapabilities: ...

    def begin_upload(
        self,
        identity: SnapshotIdentity,
        envelope: SnapshotEnvelope,
        *,
        trusted_keys: Iterable[Path],
        progress: ProgressCallback | None = None,
        cancelled: CancellationCheck | None = None,
    ) -> AbstractContextManager[SnapshotUpload]:
        """Open a transfer for the exact objects authenticated by the envelope."""
        ...

    def open_snapshot(
        self,
        identity: SnapshotIdentity,
        *,
        trusted_keys: Iterable[Path],
        progress: ProgressCallback | None = None,
        cancelled: CancellationCheck | None = None,
    ) -> AbstractContextManager[SnapshotDownload]:
        """Open a published snapshot and authenticate its envelope."""
        ...

    def discover_snapshots(
        self,
        repository_id: RepositoryId,
        server_id: ServerId,
        *,
        trusted_keys: Iterable[Path],
        cancelled: CancellationCheck | None = None,
    ) -> Iterator[SnapshotIdentity]:
        """Discover authenticated snapshot identities through listing or a catalog."""
        ...


def _check_transfer_cancelled(cancelled: CancellationCheck | None) -> None:
    if cancelled is not None and cancelled():
        raise TransferCancelled("The transfer was cancelled.")
