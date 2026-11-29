"""Private filesystem storage for signed version 1 snapshot objects."""

import hashlib
import os
import stat
from collections.abc import Generator, Iterable, Iterator
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from functools import partial
from io import BytesIO
from pathlib import Path
from typing import BinaryIO
from uuid import UUID

from .archive import _check_output_path, _fd_path, _open_directory
from .archive_parts import (
    _new_file,
    _part_name,
    _same_version,
    _sync_file,
    _verify_parts,
)
from .errors import ArchiveError, PublicationUncertain
from .manifests import (
    ArchiveIntegrity,
    ComponentId,
    RepositoryId,
    ServerId,
    SnapshotId,
    SnapshotIdentity,
    TransportIndex,
)
from .signatures import MAX_SIGNATURE_BYTES
from .snapshot import (
    _INDEX,
    _MANIFEST,
    _METADATA_LIMIT,
    _SIGNATURE,
    _archive_directories,
    _integrity,
)
from .snapshot_transfer import (
    _authenticate_envelope,
    _cancel_guard,
    _emit,
    _provider_failures,
    _recover_snapshot,
)
from .storage import (
    StorageJob,
    StorageManager,
    StoragePolicy,
    _directory,
    _is_id,
    _mount_id,
    _node,
    _private_directory,
)
from .storage_provider import (
    AlreadyExists,
    CancellationCheck,
    IntegrityError,
    MetadataObject,
    ObjectId,
    ObjectNotFound,
    ObjectSpec,
    ProgressCallback,
    ProviderCapabilities,
    ProviderError,
    SnapshotDownload,
    SnapshotEnvelope,
    SnapshotUpload,
    TransferCancelled,
    TransferProgress,
    TransferState,
    UnsafeStoragePath,
    _check_transfer_cancelled,
    metadata_object_id,
)


class LocalStorageProvider:
    """Store portable snapshot directories under an existing private root."""

    def __init__(self, root: Path, *, storage: StorageManager | None = None) -> None:
        self._root_path = root.absolute()
        self._storage = storage or StorageManager(
            StoragePolicy(staging_directory=self._root_path)
        )

    @property
    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            directory_listing=True,
            atomic_snapshot_publication=True,
            object_deletion=False,
            resumable_transfers=False,
        )

    @contextmanager
    def begin_upload(
        self,
        identity: SnapshotIdentity,
        envelope: SnapshotEnvelope,
        *,
        trusted_keys: Iterable[Path],
        progress: ProgressCallback | None = None,
        cancelled: CancellationCheck | None = None,
    ) -> Iterator[SnapshotUpload]:
        _require_identity(identity)
        keys = tuple(trusted_keys)
        _check_transfer_cancelled(cancelled)
        index = _authenticate_envelope(envelope, identity, keys, cancelled)
        records = _snapshot_objects(index, envelope)
        output = (
            self._root_path
            / str(identity.repository_id)
            / str(identity.server_id)
            / str(identity.snapshot_id)
        )
        with (
            _provider_failures(),
            self._root() as root,
            _server(
                root, identity.repository_id, identity.server_id, create=True
            ) as server,
        ):

            def check_location(
                destination: int, staging: int, _registry: int | None
            ) -> None:
                if not os.path.samestat(os.fstat(server), os.fstat(destination)):
                    raise UnsafeStoragePath("The provider catalog directory changed.")
                _require_outside_snapshots(staging)

            with self._storage.job(output, check_location=check_location) as job:
                job.preflight(
                    sum(record.spec.integrity.size_bytes for record in records.values())
                )
                job.path.mkdir(mode=0o700)
                with _open_directory(job.path) as staged:
                    transfer = _LocalUpload(
                        job, staged, index, envelope, records, keys, progress, cancelled
                    )
                    try:
                        for kind, _, data in _metadata_objects(envelope):
                            with BytesIO(data) as source:
                                transfer.upload_object(
                                    metadata_object_id(identity, kind), source
                                )
                        yield transfer
                    except BaseException as error:
                        transfer.fail(error)
                        raise
                    finally:
                        transfer.close()

    @contextmanager
    def open_snapshot(
        self,
        identity: SnapshotIdentity,
        *,
        trusted_keys: Iterable[Path],
        progress: ProgressCallback | None = None,
        cancelled: CancellationCheck | None = None,
    ) -> Iterator[SnapshotDownload]:
        _require_identity(identity)
        _check_transfer_cancelled(cancelled)
        with (
            _provider_failures(),
            self._root() as root,
            _server(root, identity.repository_id, identity.server_id) as server,
            _private_child(server, str(identity.snapshot_id)) as snapshot,
        ):
            envelope = _read_envelope(snapshot, cancelled)
            index = _authenticate_envelope(envelope, identity, trusted_keys, cancelled)
            reader = _LocalDownload(
                snapshot,
                root,
                index,
                envelope,
                self._storage.policy.buffer_size,
                progress,
                cancelled,
            )
            try:
                yield reader
            finally:
                reader.close()

    def discover_snapshots(
        self,
        repository_id: RepositoryId,
        server_id: ServerId,
        *,
        trusted_keys: Iterable[Path],
        cancelled: CancellationCheck | None = None,
    ) -> Iterator[SnapshotIdentity]:
        keys = tuple(trusted_keys)
        with _provider_failures(), self._root() as root, ExitStack() as opened:
            _check_transfer_cancelled(cancelled)
            try:
                server = opened.enter_context(_server(root, repository_id, server_id))
            except FileNotFoundError:
                return
            with os.scandir(server) as entries:
                for entry in entries:
                    _check_transfer_cancelled(cancelled)
                    if not _is_id(entry.name):
                        continue
                    identity = SnapshotIdentity(
                        repository_id, server_id, SnapshotId(UUID(entry.name))
                    )
                    with _private_child(server, entry.name) as snapshot:
                        envelope = _read_envelope(snapshot, cancelled)
                        _authenticate_envelope(envelope, identity, keys, cancelled)
                    yield identity

    def recover_snapshot(
        self,
        identity: SnapshotIdentity,
        output: Path,
        *,
        trusted_keys: Iterable[Path],
        identity_file: Path,
        component_ids: Iterable[ComponentId] | None = None,
        storage: StorageManager | None = None,
        progress: ProgressCallback | None = None,
        cancelled: CancellationCheck | None = None,
    ) -> tuple[Path, ...]:
        """Publish verified TARs for disposable recovery from an existing store."""
        with _provider_failures(), self._root() as root:

            def check_location(
                destination: int, staging: int, registry: int | None
            ) -> None:
                try:
                    _check_output_path(root, destination, staging, registry)
                except ArchiveError:
                    raise UnsafeStoragePath(
                        "Recovery destinations and staging must be outside the provider store."
                    ) from None
                _require_outside_snapshots(destination, staging)

            with self.open_snapshot(
                identity,
                trusted_keys=trusted_keys,
                progress=progress,
                cancelled=cancelled,
            ) as reader:
                return _recover_snapshot(
                    reader,
                    output,
                    identity_file=identity_file,
                    component_ids=component_ids,
                    storage=storage or StorageManager(),
                    check_location=check_location,
                    cancelled=cancelled,
                )

    @contextmanager
    def _root(self) -> Iterator[int]:
        with _directory(self._root_path) as root:
            _require_outside_snapshots(root)
            if not _private_directory(root):
                raise UnsafeStoragePath(
                    "The provider root must be owned by this user with mode 0700."
                )
            yield root


@dataclass(frozen=True, slots=True)
class _Object:
    spec: ObjectSpec
    path: tuple[str, ...]


def _metadata_objects(
    envelope: SnapshotEnvelope,
) -> tuple[tuple[MetadataObject, str, bytes], ...]:
    return (
        (MetadataObject.INDEX, _INDEX, envelope.index),
        (MetadataObject.SIGNATURE, _SIGNATURE, envelope.signature),
        (MetadataObject.MANIFEST, _MANIFEST, envelope.encrypted_manifest),
    )


def _snapshot_objects(
    index: TransportIndex, envelope: SnapshotEnvelope
) -> dict[ObjectId, _Object]:
    objects = {}
    for kind, name, data in _metadata_objects(envelope):
        identifier = metadata_object_id(index.identity, kind)
        objects[identifier] = _Object(ObjectSpec(identifier, _integrity(data)), (name,))
    for archive in index.archives:
        for part in archive.parts:
            identifier = ObjectId(part.part_id)
            objects[identifier] = _Object(
                ObjectSpec(identifier, part.integrity),
                (
                    str(archive.component_id),
                    str(archive.archive_id),
                    _part_name(part.part_id),
                ),
            )
    return objects


def _lookup(objects: dict[ObjectId, _Object], object_id: ObjectId) -> _Object:
    if not isinstance(object_id, UUID) or object_id not in objects:
        raise ObjectNotFound(
            "The object identifier is absent from the authenticated snapshot."
        )
    return objects[object_id]


class _LocalUpload:
    def __init__(
        self,
        job: StorageJob,
        root: int,
        index: TransportIndex,
        envelope: SnapshotEnvelope,
        objects: dict[ObjectId, _Object],
        trusted_keys: tuple[Path, ...],
        progress: ProgressCallback | None,
        cancelled: CancellationCheck | None,
    ) -> None:
        self._job = job
        self._root = root
        self._index = index
        self._envelope = envelope
        self._objects = objects
        self._keys = trusted_keys
        self._progress = progress
        self._cancelled = cancelled
        self._state = TransferState.UPLOADING
        self._pending = set(objects)
        self._total = sum(item.spec.integrity.size_bytes for item in objects.values())
        self._transferred = 0

    @property
    def state(self) -> TransferState:
        return self._state

    def upload_object(self, object_id: ObjectId, source: BinaryIO) -> ArchiveIntegrity:
        with self._operation():
            record = _lookup(self._objects, object_id)
            if object_id not in self._pending:
                raise AlreadyExists(
                    "The object has already been uploaded in this transaction."
                )
            expected = record.spec.integrity
            self._job.preflight(expected.size_bytes)
            digest = hashlib.sha256()
            processed = 0
            with (
                _object_parent(self._root, record.path, create=True) as parent,
                _new_file(_fd_path(parent) / record.path[-1]) as target,
            ):
                while processed < expected.size_bytes:
                    _check_transfer_cancelled(self._cancelled)
                    count = min(
                        self._job.policy.buffer_size, expected.size_bytes - processed
                    )
                    data = source.read(count)
                    if not data or len(data) > count:
                        raise IntegrityError(
                            "The upload source differs from the signed object size."
                        )
                    self._job.write(target, data)
                    digest.update(data)
                    processed += len(data)
                    self._transferred += len(data)
                    self._report(processed, expected.size_bytes, object_id)
                _check_transfer_cancelled(self._cancelled)
                if source.read(1) or digest.hexdigest() != expected.sha256:
                    raise IntegrityError(
                        "The upload source differs from the signed object size or SHA-256."
                    )
                _sync_file(target)
            self._pending.remove(object_id)
        return expected

    def publish(self) -> TransportIndex:
        with self._operation():
            if self._pending:
                raise IntegrityError("The upload is missing required signed objects.")
            self._state = TransferState.VERIFYING
            self._report(0, self._total)
            stored = _read_envelope(self._root, self._cancelled)
            if stored != self._envelope:
                raise IntegrityError(
                    "The stored envelope differs from the authenticated upload envelope."
                )
            _authenticate_envelope(
                stored, self._index.identity, self._keys, self._cancelled
            )
            guard = _cancel_guard(self._cancelled)
            verified = (
                len(stored.index)
                + len(stored.signature)
                + len(stored.encrypted_manifest)
            )
            for archive, archive_fd in _archive_directories(
                self._root, self._index.archives
            ):
                _verify_parts(archive_fd, archive, None, guard, job=self._job)
                os.fsync(archive_fd)
                verified += archive.ciphertext.size_bytes
                self._report(verified, self._total)
            for component in {archive.component_id for archive in self._index.archives}:
                with _private_child(self._root, str(component)) as fd:
                    os.fsync(fd)
            os.fsync(self._root)
            self._state = TransferState.VERIFIED
            self._report(verified, self._total)
            self._job.publish(partial(_check_transfer_cancelled, self._cancelled))
            self._state = TransferState.COMPLETE
            self._report(self._total, self._total)
        return self._index

    @contextmanager
    def _operation(self) -> Iterator[None]:
        if self._state is not TransferState.UPLOADING:
            raise ProviderError("The upload is outside its active transfer phase.")
        try:
            with _provider_failures():
                _check_transfer_cancelled(self._cancelled)
                yield
        except BaseException as error:
            self.fail(error)
            raise

    def fail(self, error: BaseException) -> None:
        if self._state not in (
            TransferState.UPLOADING,
            TransferState.VERIFYING,
            TransferState.VERIFIED,
        ):
            return
        if isinstance(error, TransferCancelled):
            self._state = TransferState.CANCELLED
        elif isinstance(error, PublicationUncertain):
            self._state = TransferState.UNCERTAIN
        else:
            self._state = TransferState.FAILED
        self._report(self._transferred, self._total)

    def close(self) -> None:
        if self._state is TransferState.UPLOADING:
            self._state = TransferState.CANCELLED
            self._report(self._transferred, self._total)

    def _report(self, size: int, total: int, object_id: ObjectId | None = None) -> None:
        _emit(
            self._progress,
            TransferProgress(self._index.identity, self._state, size, total, object_id),
        )


class _LocalDownload:
    def __init__(
        self,
        root: int,
        store: int,
        index: TransportIndex,
        envelope: SnapshotEnvelope,
        buffer_size: int,
        progress: ProgressCallback | None,
        cancelled: CancellationCheck | None,
    ) -> None:
        self._root = root
        self._store = store
        self._index = index
        self._envelope = envelope
        self._objects = _snapshot_objects(index, envelope)
        self._buffer_size = buffer_size
        self._progress = progress
        self._cancelled = cancelled
        self._active = True

    @property
    def index(self) -> TransportIndex:
        return self._index

    @property
    def envelope(self) -> SnapshotEnvelope:
        return self._envelope

    @property
    def objects(self) -> tuple[ObjectSpec, ...]:
        return tuple(item.spec for item in self._objects.values())

    def check_recovery_location(
        self, destination: int, staging: int, registry: int | None
    ) -> None:
        if not self._active:
            raise ProviderError("The local snapshot download session has closed.")
        try:
            _check_output_path(self._store, destination, staging, registry)
        except ArchiveError:
            raise UnsafeStoragePath(
                "Restore outside the local provider store."
            ) from None

    def close(self) -> None:
        self._active = False

    @contextmanager
    def download_object(self, object_id: ObjectId) -> Iterator[Iterator[bytes]]:
        with _provider_failures():
            if not self._active:
                raise ProviderError("The snapshot download session has closed.")
            _check_transfer_cancelled(self._cancelled)
            record = _lookup(self._objects, object_id)
            processed = 0
            complete = False

            def report(state: TransferState) -> None:
                _emit(
                    self._progress,
                    TransferProgress(
                        self._index.identity,
                        state,
                        processed,
                        record.spec.integrity.size_bytes,
                        object_id,
                    ),
                )

            def chunks() -> Generator[bytes, None, None]:
                nonlocal processed, complete
                if not self._active:
                    raise ProviderError("The snapshot download session has closed.")
                expected = record.spec.integrity
                digest = hashlib.sha256()
                with (
                    _provider_failures(),
                    _object_parent(self._root, record.path) as parent,
                    _private_file(parent, record.path[-1]) as stream,
                ):
                    before = os.fstat(stream.fileno())
                    if before.st_size != expected.size_bytes:
                        raise IntegrityError(
                            "The stored object differs from the signed size."
                        )
                    while processed < expected.size_bytes:
                        _check_transfer_cancelled(self._cancelled)
                        data = stream.read(
                            min(self._buffer_size, expected.size_bytes - processed)
                        )
                        if not data:
                            raise IntegrityError(
                                "The stored object ended before the signed size."
                            )
                        digest.update(data)
                        processed += len(data)
                        report(TransferState.DOWNLOADING)
                        yield data
                    _check_transfer_cancelled(self._cancelled)
                    report(TransferState.VERIFYING)
                    current = os.stat(
                        record.path[-1], dir_fd=parent, follow_symlinks=False
                    )
                    if (
                        stream.read(1)
                        or not _same_version(before, os.fstat(stream.fileno()))
                        or not _same_version(before, current)
                        or digest.hexdigest() != expected.sha256
                    ):
                        raise IntegrityError(
                            "The stored object differs from the signed SHA-256 or changed during download."
                        )
                complete = True
                report(TransferState.VERIFIED)

            try:
                with closing(chunks()) as content:
                    yield content
                if not complete:
                    raise ProviderError(
                        "The object download ended before verification."
                    )
            except TransferCancelled:
                report(TransferState.CANCELLED)
                raise
            except GeneratorExit:
                cancelled = self._cancelled is not None and self._cancelled()
                report(TransferState.CANCELLED if cancelled else TransferState.FAILED)
                raise
            except BaseException:
                report(TransferState.FAILED)
                raise
            else:
                report(TransferState.COMPLETE)


@contextmanager
def _server(
    root: int, repository: RepositoryId, server: ServerId, *, create: bool = False
) -> Iterator[int]:
    if (
        not isinstance(repository, UUID)
        or not isinstance(server, UUID)
        or not all(_is_id(str(value)) for value in (repository, server))
    ):
        raise UnsafeStoragePath("Repository and server require opaque UUID identities.")
    with (
        _private_child(root, str(repository), create=create) as repo,
        _private_child(repo, str(server), create=create) as fd,
    ):
        yield fd


@contextmanager
def _private_child(parent: int, name: str, *, create: bool = False) -> Iterator[int]:
    created = False
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
            created = True
        except FileExistsError:
            pass
    with _directory(name, parent) as fd:
        if not _private_directory(fd) or _mount_id(fd) != _mount_id(parent):
            raise UnsafeStoragePath(
                "A provider directory is unowned, has unsafe permissions or crosses a mount."
            )
        if created:
            os.fsync(parent)
        yield fd


@contextmanager
def _object_parent(
    root: int, path: tuple[str, ...], *, create: bool = False
) -> Iterator[int]:
    with ExitStack() as opened:
        for name in path[:-1]:
            root = opened.enter_context(_private_child(root, name, create=create))
        yield root


@contextmanager
def _private_file(parent: int, name: str) -> Iterator[BinaryIO]:
    with ExitStack() as opened:
        try:
            node, attributes = opened.enter_context(
                _node(parent, name, _mount_id(parent))
            )
        except ArchiveError:
            raise UnsafeStoragePath(
                "A stored object is linked, unowned, public or across a mount."
            ) from None
        if not stat.S_ISREG(attributes.st_mode):
            raise UnsafeStoragePath("A stored object must be a private regular file.")
        fd = os.open(_fd_path(node), os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            yield stream


def _read_envelope(
    snapshot: int, cancelled: CancellationCheck | None
) -> SnapshotEnvelope:
    values = []
    for name, limit in (
        (_INDEX, _METADATA_LIMIT),
        (_SIGNATURE, MAX_SIGNATURE_BYTES),
        (_MANIFEST, _METADATA_LIMIT),
    ):
        _check_transfer_cancelled(cancelled)
        with _private_file(snapshot, name) as stream:
            before = os.fstat(stream.fileno())
            if not 0 < before.st_size <= limit:
                raise IntegrityError(
                    "A stored snapshot metadata object exceeds its permitted size."
                )
            data = stream.read(limit + 1)
            if len(data) != before.st_size or not _same_version(
                before, os.fstat(stream.fileno())
            ):
                raise IntegrityError(
                    "A stored snapshot metadata object changed while being read."
                )
            values.append(data)
    return SnapshotEnvelope(*values)


def _require_identity(identity: SnapshotIdentity) -> None:
    if not isinstance(identity, SnapshotIdentity):
        raise UnsafeStoragePath(
            "A provider snapshot requires a validated snapshot identity."
        )


def _require_outside_snapshots(*directories: int) -> None:
    for directory in directories:
        path = Path(os.readlink(_fd_path(directory)))
        for ancestor in (path, *path.parents):
            with _directory(ancestor) as fd:
                try:
                    os.stat(_INDEX, dir_fd=fd, follow_symlinks=False)
                    os.stat(_SIGNATURE, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise UnsafeStoragePath(
                    "A provider or staging root cannot be inside a completed snapshot."
                )
