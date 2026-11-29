"""Bounded capture, independent object verification and journaled publication."""

import hashlib
import os
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from contextlib import AbstractContextManager, ExitStack
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Event, Lock
from typing import Protocol
from uuid import UUID, uuid4

from .archive import _open_directory
from .archive_parts import DEFAULT_PART_SIZE, _same_version
from .catalog import CatalogObject
from .local_storage import _read_envelope
from .manifests import (
    ArchiveIntegrity,
    ComponentId,
    SnapshotIdentity,
    SnapshotManifest,
    TransportIndex,
)
from .rolling_journal import (
    _SEALED,
    RollingObject,
    RollingObjectRecord,
    RollingObjectState,
    RollingPhase,
    RollingTransfer,
    _stored_file,
    _TransferJournal,
)
from .snapshot import _integrity
from .snapshot_capture import CompletedPart, capture_snapshot
from .snapshot_transfer import _authenticate_envelope, _provider_failures
from .storage import StorageJob, StorageManager, _directory, _lock
from .storage_provider import (
    AlreadyExists,
    CancellationCheck,
    IntegrityError,
    MetadataObject,
    ObjectId,
    ObjectNotFound,
    ObjectSpec,
    ResourceLimitExceeded,
    SnapshotEnvelope,
    TransferUncertain,
    _check_transfer_cancelled,
    metadata_object_id,
)


class UploadRejected(IntegrityError):
    """The target proved that the attempted object upload did not take place."""


class RollingTarget(Protocol):
    """A destination session bound to one snapshot.

    An independent session must retrieve from the destination, through a
    path that cannot substitute the upload buffer or uploader's cache.
    A combined writer and reader may supply a separate verification_origin and
    a verification_committed hook for cleanup after the durable receipt.
    """

    @property
    def identity(self) -> SnapshotIdentity: ...

    @property
    def origin(self) -> UUID: ...

    @property
    def independently_readable(self) -> bool: ...

    @property
    def protected_directories(self) -> tuple[int, ...]: ...

    def put(
        self,
        item: RollingObject,
        chunks: Callable[[], Iterator[bytes]],
        cancelled: CancellationCheck | None,
    ) -> CatalogObject: ...

    def read(
        self,
        item: RollingObject,
        receipt: CatalogObject,
        upload_origin: UUID,
        cancelled: CancellationCheck | None,
    ) -> AbstractContextManager[Iterable[bytes]]: ...

    def publish(
        self,
        index: TransportIndex,
        envelope: SnapshotEnvelope,
        receipts: tuple[CatalogObject, ...],
        upload_origin: UUID,
        cancelled: CancellationCheck | None,
    ) -> None: ...


@dataclass(frozen=True, slots=True)
class RollingPolicy:
    part_size: int = DEFAULT_PART_SIZE
    maximum_parts: int = 3
    maximum_buffer_bytes: int | None = None
    concurrent_uploads: int = 1
    bytes_per_second: int | None = None

    def __post_init__(self) -> None:
        for value in (
            self.part_size,
            self.maximum_parts,
            self.concurrent_uploads,
        ):
            if type(value) is not int or value < 1:
                raise ResourceLimitExceeded(
                    "Rolling capture limits must be positive integers."
                )
        _rate_limit(self.bytes_per_second)
        if self.maximum_buffer_bytes is not None and (
            type(self.maximum_buffer_bytes) is not int or self.maximum_buffer_bytes < 1
        ):
            raise ResourceLimitExceeded("The rolling byte limit must be positive.")
        if (
            self.part_size > self.buffer_limit
            or not 1 <= self.concurrent_uploads <= min(self.maximum_parts, 32)
        ):
            raise ResourceLimitExceeded(
                "The rolling byte limit must fit a full part and the upload count must fit the buffer and worker limit."
            )

    @property
    def buffer_limit(self) -> int:
        if self.maximum_buffer_bytes is not None:
            return self.maximum_buffer_bytes
        return self.maximum_parts * self.part_size


@dataclass(frozen=True, slots=True)
class RollingResult:
    index: TransportIndex
    transfer: RollingTransfer


class _Bandwidth:
    def __init__(self, limit: int | None) -> None:
        self._limit = limit
        self._next_write = 0.0
        self._lock = Lock()

    def wait(self, count: int, cancelled: CancellationCheck | None) -> None:
        if self._limit is None:
            return
        with self._lock:
            deadline = max(time.monotonic(), self._next_write) + count / self._limit
            self._next_write = deadline
        while (remaining := deadline - time.monotonic()) > 0:
            _check_transfer_cancelled(cancelled)
            time.sleep(min(remaining, 0.05))


def inspect_rolling_transfer(
    workspace: Path, identity: SnapshotIdentity
) -> tuple[RollingTransfer, tuple[RollingObjectRecord, ...]]:
    """Read durable progress without connecting to storage."""
    with _TransferJournal.open(workspace, identity, StorageManager()) as journal:
        return journal.head(), tuple(journal.parts())


def capture_rolling_snapshot(
    draft: SnapshotManifest,
    workspace: Path,
    target: RollingTarget,
    *,
    recipients: Iterable[str],
    signing_key: Path,
    signing_public_key: Path,
    policy: RollingPolicy | None = None,
    storage: StorageManager | None = None,
    exclusions: Mapping[ComponentId, Iterable[str]] | None = None,
    secret_paths: Iterable[Path] = (),
    cancelled: CancellationCheck | None = None,
) -> RollingResult:
    """Capture once, submit parts in bounded flight, and seal the version 1 envelope."""
    _require_target(draft.identity, target)
    policy = policy or RollingPolicy()
    manager = storage or StorageManager()
    throttle = _Bandwidth(policy.bytes_per_second)
    with _TransferJournal.open(
        workspace, draft.identity, manager, start_origin=target.origin
    ) as journal:
        rolling = _PartBuffer(journal, target, policy, throttle, cancelled)
        try:
            capture_snapshot(
                draft,
                journal.path / _SEALED,
                recipients=recipients,
                signing_key=signing_key,
                signing_public_key=signing_public_key,
                part_size=policy.part_size,
                storage=manager,
                exclusions=exclusions,
                secret_paths=secret_paths,
                cancelled=rolling.cancelled,
                _rolling=rolling,
            )
        except BaseException as error:
            try:
                # A seal already visible after a sync failure may be reconciled.
                os.stat(_SEALED, dir_fd=journal.root, follow_symlinks=False)
            except FileNotFoundError:
                try:
                    journal.set_head(
                        replace(journal.head(), phase=RollingPhase.ABANDONED)
                    )
                except (OSError, IntegrityError, ResourceLimitExceeded):
                    error.add_note("The rolling journal retains its capture intent.")
            raise
        with journal.payload() as (payload, _registry):
            index, envelope = _read_seal(
                journal, payload, (signing_public_key,), cancelled
            )
            _submit_envelope(
                journal, payload, index, envelope, target, throttle, cancelled
            )
            if target.independently_readable:
                _finish(journal, payload, index, envelope, target, cancelled)
        return RollingResult(index, journal.head())


def submit_rolling_metadata(
    workspace: Path,
    identity: SnapshotIdentity,
    target: RollingTarget,
    *,
    trusted_keys: Iterable[Path],
    storage: StorageManager | None = None,
    bytes_per_second: int | None = None,
    cancelled: CancellationCheck | None = None,
) -> RollingResult:
    """Send previously unattempted envelope objects from a sealed capture."""
    _require_target(identity, target)
    with _TransferJournal.open(
        workspace, identity, storage or StorageManager()
    ) as journal:
        with journal.payload() as (payload, _registry):
            index, envelope = _read_seal(journal, payload, trusted_keys, cancelled)
            _submit_envelope(
                journal,
                payload,
                index,
                envelope,
                target,
                _Bandwidth(_rate_limit(bytes_per_second)),
                cancelled,
            )
        return RollingResult(index, journal.head())


def finish_rolling_snapshot(
    workspace: Path,
    identity: SnapshotIdentity,
    target: RollingTarget,
    *,
    trusted_keys: Iterable[Path],
    storage: StorageManager | None = None,
    cancelled: CancellationCheck | None = None,
) -> RollingResult:
    """Independently verify and publish all objects bound by the sealed signature."""
    _require_target(identity, target)
    with (
        _TransferJournal.open(
            workspace, identity, storage or StorageManager()
        ) as journal,
        journal.payload() as (payload, _registry),
    ):
        index, envelope = _read_seal(journal, payload, trusted_keys, cancelled)
        _finish(journal, payload, index, envelope, target, cancelled)
        return RollingResult(index, journal.head())


def reconcile_rolling_object(
    workspace: Path,
    identity: SnapshotIdentity,
    target: RollingTarget,
    reference: CatalogObject,
    *,
    storage: StorageManager | None = None,
    cancelled: CancellationCheck | None = None,
) -> RollingObjectRecord:
    """Match a known remote reference to a prior intent without resending it."""
    _require_target(identity, target)
    with _TransferJournal.open(
        workspace, identity, storage or StorageManager()
    ) as journal:
        head = journal.head()
        record = _require_record(journal, reference.spec.object_id)
        record.item.require_identity(identity)
        if (
            record.item.spec != reference.spec
            or record.state is RollingObjectState.REJECTED
            or (record.receipt is not None and record.receipt != reference)
        ):
            raise IntegrityError(
                "The proposed reference differs from the recorded upload."
            )
        if head.phase is RollingPhase.CAPTURING:
            try:
                os.stat(_SEALED, dir_fd=journal.root, follow_symlinks=False)
            except FileNotFoundError:
                journal.set_head(replace(head, phase=RollingPhase.ABANDONED))
        with journal.payload(allow_abandoned=True) as (payload, registry):
            return _verify_and_release(
                journal,
                payload,
                record,
                reference,
                target,
                head.upload_origin,
                cancelled,
                registry=registry,
            )


def _rate_limit(value: int | None) -> int | None:
    if value is not None and (type(value) is not int or value < 1):
        raise ResourceLimitExceeded(
            "The upload bandwidth limit must be a positive byte count."
        )
    return value


def _require_target(identity: SnapshotIdentity, target: RollingTarget) -> None:
    if target.identity != identity:
        raise IntegrityError("The rolling target belongs to a different snapshot.")


def _require_record(
    journal: _TransferJournal, identifier: ObjectId
) -> RollingObjectRecord:
    record = journal.part(identifier)
    if record is None:
        raise ObjectNotFound("A required object has no recorded upload intent.")
    return record


def _read_seal(
    journal: _TransferJournal,
    payload: int,
    keys: Iterable[Path],
    cancelled: CancellationCheck | None,
) -> tuple[TransportIndex, SnapshotEnvelope]:
    envelope = _read_envelope(payload, cancelled)
    return _authenticate_envelope(
        envelope, journal.head().identity, keys, cancelled
    ), envelope


def _envelope_objects(
    index: TransportIndex, envelope: SnapshotEnvelope
) -> Iterator[RollingObject]:
    for role, data in (
        (MetadataObject.MANIFEST, envelope.encrypted_manifest),
        (MetadataObject.INDEX, envelope.index),
        (MetadataObject.SIGNATURE, envelope.signature),
    ):
        yield RollingObject(
            ObjectSpec(metadata_object_id(index.identity, role), _integrity(data)),
            metadata=role,
        )


def _submit_envelope(
    journal: _TransferJournal,
    payload: int,
    index: TransportIndex,
    envelope: SnapshotEnvelope,
    target: RollingTarget,
    throttle: _Bandwidth,
    cancelled: CancellationCheck | None,
) -> None:
    head = journal.head()
    if head.phase not in (RollingPhase.SEALED, RollingPhase.CAPTURING):
        raise AlreadyExists(
            "The rolling transfer is outside its sealed submission phase."
        )
    if head.upload_origin != target.origin:
        raise IntegrityError(
            "Submit envelope objects through the original upload destination."
        )
    os.fsync(payload)
    os.fsync(journal.root)
    journal.set_head(replace(head, phase=RollingPhase.SEALED))
    # Even a sealed envelope must have a complete set of prior acknowledgements.
    for archive in index.archives:
        for part in archive.parts:
            item = RollingObject(
                ObjectSpec(ObjectId(part.part_id), part.integrity),
                archive.component_id,
                archive.archive_id,
            )
            record = _require_record(journal, item.spec.object_id)
            if record.item != item or record.receipt is None:
                raise TransferUncertain(
                    "Resolve the rolling part uploads before sending the envelope."
                )
    for item in _envelope_objects(index, envelope):
        existing = journal.part(item.spec.object_id)
        if existing is None:
            _upload(journal, payload, item, target, throttle, cancelled)
        elif existing.item != item or existing.receipt is None:
            raise TransferUncertain(
                "A prior envelope upload must be reconciled before continuing."
            )


def _finish(
    journal: _TransferJournal,
    payload: int,
    index: TransportIndex,
    envelope: SnapshotEnvelope,
    target: RollingTarget,
    cancelled: CancellationCheck | None,
) -> None:
    if not target.independently_readable:
        raise IntegrityError(
            "An independent destination reader is required to publish a rolling snapshot."
        )
    head = journal.head()
    if head.phase not in (
        RollingPhase.SEALED,
        RollingPhase.VERIFIED,
        RollingPhase.PUBLISHED,
    ):
        raise IntegrityError(
            "A sealed snapshot with no pending catalog publication is required."
        )
    ordered = []
    for archive in index.archives:
        for part in archive.parts:
            ordered.append(
                RollingObject(
                    ObjectSpec(ObjectId(part.part_id), part.integrity),
                    archive.component_id,
                    archive.archive_id,
                )
            )
    ordered.extend(_envelope_objects(index, envelope))
    available = {record.item.spec.object_id: record for record in journal.parts()}
    if set(available) != {item.spec.object_id for item in ordered} or any(
        available[item.spec.object_id].item != item
        or available[item.spec.object_id].receipt is None
        for item in ordered
    ):
        raise IntegrityError(
            "The rolling receipts do not match the complete signed snapshot."
        )
    receipts: list[CatalogObject] = []

    def verify(
        item: RollingObject, update: Callable[[bytes], None] | None = None
    ) -> None:
        record = available[item.spec.object_id]
        reference = record.receipt
        if reference is None:
            raise IntegrityError("A signed rolling object is missing its receipt.")
        _verify_and_release(
            journal,
            payload,
            record,
            reference,
            target,
            head.upload_origin,
            cancelled,
            update,
        )
        receipts.append(reference)

    offset = 0
    for archive in index.archives:
        digest = hashlib.sha256()
        for _ in archive.parts:
            verify(ordered[offset], digest.update)
            offset += 1
        if digest.hexdigest() != archive.ciphertext.sha256:
            raise IntegrityError(
                "Retrieved parts do not match the signed archive aggregate."
            )
    for item in ordered[offset:]:
        verify(item)
    journal.set_head(replace(head, phase=RollingPhase.VERIFIED))
    _check_transfer_cancelled(cancelled)
    target.publish(index, envelope, tuple(receipts), head.upload_origin, cancelled)
    journal.set_head(replace(head, phase=RollingPhase.PUBLISHED))


def _checked_bytes(
    chunks: Iterable[bytes],
    expected: ArchiveIntegrity,
    cancelled: CancellationCheck | None,
) -> Iterator[bytes]:
    digest = hashlib.sha256()
    count = 0
    for chunk in chunks:
        _check_transfer_cancelled(cancelled)
        if (
            type(chunk) is not bytes
            or not chunk
            or count + len(chunk) > expected.size_bytes
        ):
            raise IntegrityError(
                "Transferred bytes exceed or differ from the object size."
            )
        digest.update(chunk)
        count += len(chunk)
        yield chunk
    _check_transfer_cancelled(cancelled)
    if count != expected.size_bytes or digest.hexdigest() != expected.sha256:
        raise IntegrityError(
            "Transferred bytes differ from the object size or SHA-256."
        )


def _upload(
    journal: _TransferJournal,
    payload: int,
    item: RollingObject,
    target: RollingTarget,
    throttle: _Bandwidth,
    cancelled: CancellationCheck | None,
) -> RollingObjectRecord:
    _check_transfer_cancelled(cancelled)
    item.require_identity(target.identity)
    if journal.part(item.spec.object_id) is not None:
        raise AlreadyExists("The rolling journal already contains an upload attempt.")
    record = RollingObjectRecord(item, uuid4(), RollingObjectState.ATTEMPTING)
    with _stored_file(payload, item) as (parent, source):
        before = os.fstat(source.fileno())
        if before.st_size != item.spec.integrity.size_bytes:
            raise IntegrityError("The staged object has the wrong size.")
        fully_read = False

        def read() -> Iterator[bytes]:
            nonlocal fully_read
            fully_read = False
            source.seek(0)
            for chunk in _checked_bytes(
                iter(lambda: source.read(journal.storage.policy.buffer_size), b""),
                item.spec.integrity,
                cancelled,
            ):
                throttle.wait(len(chunk), cancelled)
                yield chunk
            if not _same_version(before, os.fstat(source.fileno())):
                raise IntegrityError("The rolling source changed during upload.")
            fully_read = True

        os.fsync(parent)
        journal.set_part(record)
        try:
            send_staged = getattr(target, "put_staged", None)
            if item.metadata is None and throttle._limit is None and send_staged:
                receipt = send_staged(record, payload, read, cancelled)
            else:
                receipt = target.put(item, read, cancelled)
            if not fully_read or receipt.spec != item.spec:
                raise TransferUncertain(
                    "The target acknowledgement does not match the upload."
                )
        except UploadRejected:
            journal.set_part(replace(record, state=RollingObjectState.REJECTED))
            raise
        except BaseException as error:
            try:
                journal.set_part(replace(record, state=RollingObjectState.UNCERTAIN))
            except (OSError, IntegrityError, ResourceLimitExceeded):
                error.add_note("The unresolved upload intent was preserved.")
            raise
        record = replace(record, state=RollingObjectState.ACKNOWLEDGED, receipt=receipt)
        journal.set_part(record)
    return record


def _verify_and_release(
    journal: _TransferJournal,
    payload: int,
    record: RollingObjectRecord,
    reference: CatalogObject,
    target: RollingTarget,
    upload_origin: UUID,
    cancelled: CancellationCheck | None,
    update: Callable[[bytes], None] | None = None,
    *,
    registry: int | None = None,
) -> RollingObjectRecord:
    if not target.independently_readable:
        raise IntegrityError("The upload source cannot authorize independent cleanup.")
    if reference.spec != record.item.spec:
        raise IntegrityError("The readback reference differs from the upload intent.")
    with target.read(record.item, reference, upload_origin, cancelled) as chunks:
        for chunk in _checked_bytes(chunks, reference.spec.integrity, cancelled):
            if update is not None:
                update(chunk)
    verified = record.verified(
        reference, getattr(target, "verification_origin", target.origin)
    )
    journal.set_part(verified)
    committed = getattr(target, "verification_committed", None)
    if committed is not None:
        committed(record.item, cancelled)
    if record.item.metadata is not None or verified.released:
        return verified
    _release_part(
        payload, verified, journal.storage.policy.buffer_size, cancelled, registry
    )
    released = replace(verified, released=True)
    journal.set_part(released)
    return released


def _release_part(
    payload: int,
    record: RollingObjectRecord,
    buffer_size: int,
    cancelled: CancellationCheck | None,
    registry: int | None,
) -> None:
    item = record.item
    try:
        with ExitStack() as opened, _stored_file(payload, item) as (parent, stream):
            state = os.fstat(stream.fileno())
            for _ in _checked_bytes(
                iter(lambda: stream.read(buffer_size), b""),
                item.spec.integrity,
                cancelled,
            ):
                pass
            if registry is not None:
                # Use a separate file description so the flock also coordinates threads.
                lock_fd = opened.enter_context(_directory(".", registry))
                opened.enter_context(_lock(lock_fd))
            name = item.path[-1]
            if not _same_version(state, os.fstat(stream.fileno())) or not _same_version(
                state, os.stat(name, dir_fd=parent, follow_symlinks=False)
            ):
                raise IntegrityError(
                    "The verified local part was substituted before cleanup."
                )
            _check_transfer_cancelled(cancelled)
            os.unlink(name, dir_fd=parent)
            os.fsync(parent)
    except FileNotFoundError:
        # A prior release may have crossed the unlink and journal update boundary.
        pass


class _PartBuffer:
    def __init__(
        self,
        journal: _TransferJournal,
        target: RollingTarget,
        limits: RollingPolicy,
        throttle: _Bandwidth,
        cancelled: CancellationCheck | None,
    ) -> None:
        self._journal = journal
        self._target = target
        self._limits = limits
        self._throttle = throttle
        self._external = cancelled
        self._stopped = Event()
        self._worker_failed = Event()
        self._running: dict[Future[bool], int] = {}
        self._retained = 0
        self._bytes_retained = 0
        self._workers: ThreadPoolExecutor | None = None

    def cancelled(self) -> bool:
        return self._stopped.is_set() or (
            self._external is not None and self._external()
        )

    def protected_directories(self) -> tuple[int, ...]:
        return (self._journal.root, *self._target.protected_directories)

    def start(self, job: StorageJob) -> None:
        self._job = job
        self._journal.set_head(
            replace(self._journal.head(), staging_job=job.staging_name)
        )
        self._workers = ThreadPoolExecutor(max_workers=self._limits.concurrent_uploads)

    def reserve(self) -> None:
        # Reserve the next full-sized file before opening it. The synchronous pipe
        # callback stops consuming age output while the window is full.
        while True:
            _check_transfer_cancelled(self.cancelled)
            self._harvest(block=False)
            if (
                self._retained + len(self._running) < self._limits.maximum_parts
                and self._bytes_retained
                + sum(self._running.values())
                + self._limits.part_size
                <= self._limits.buffer_limit
            ):
                self._job.preflight(self._limits.part_size)
                return
            if not self._running:
                raise ResourceLimitExceeded(
                    "The rolling buffer is full of unverified parts. Preserve this capture and use a new identity."
                )
            self._harvest(block=True)

    def ready(self, part: CompletedPart) -> None:
        item = RollingObject(
            ObjectSpec(ObjectId(part.part.part_id), part.part.integrity),
            part.component_id,
            part.archive_id,
        )
        if self._workers is None:
            raise IntegrityError("The rolling upload buffer has not started.")
        future = self._workers.submit(self._send, item)
        self._running[future] = item.spec.integrity.size_bytes

    def _send(self, item: RollingObject) -> bool:
        if self._worker_failed.is_set():
            return False
        try:
            with _provider_failures(), _open_directory(self._job.path) as payload:
                record = _upload(
                    self._journal,
                    payload,
                    item,
                    self._target,
                    self._throttle,
                    self.cancelled,
                )
                if not self._target.independently_readable:
                    return False
                reference = record.receipt
                if reference is None:
                    raise IntegrityError(
                        "A rolling part is missing its upload receipt."
                    )
                _verify_and_release(
                    self._journal,
                    payload,
                    record,
                    reference,
                    self._target,
                    self._target.origin,
                    self.cancelled,
                    registry=self._job.staging_fd,
                )
                return True
        except BaseException:
            self._worker_failed.set()
            raise

    def _harvest(self, *, block: bool) -> None:
        if self._running:
            done, _ = wait(
                self._running, timeout=0.1 if block else 0, return_when=FIRST_COMPLETED
            )
            for future in done:
                size = self._running.pop(future)
                if not future.result():
                    self._retained += 1
                    self._bytes_retained += size

    def drain(self) -> None:
        while self._running:
            _check_transfer_cancelled(self.cancelled)
            self._harvest(block=True)

    def close(self) -> None:
        self._stopped.set()
        if self._workers is not None:
            self._workers.shutdown(wait=True, cancel_futures=True)
