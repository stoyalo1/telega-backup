"""Store signed version 1 objects as documents in one private Telegram channel."""

import hashlib
import os
import re
import stat
from collections.abc import Callable, Generator, Iterable, Iterator, Mapping
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import StrEnum
from functools import partial
from pathlib import Path, PurePosixPath
from threading import Lock
from typing import BinaryIO
from uuid import UUID, uuid4

from .archive import _fd_path
from .archive_parts import _same_version
from .errors import ArchiveError
from .manifests import (
    ArchiveIntegrity,
    RepositoryId,
    ServerId,
    SnapshotIdentity,
    TransportIndex,
)
from .signatures import MAX_SIGNATURE_BYTES, _PublicKey
from .snapshot import _METADATA_LIMIT, _integrity
from .snapshot_transfer import (
    _archive_chunks,
    _authenticate_envelope,
    _emit,
    _provider_failures,
)
from .storage import (
    StorageJob,
    StorageManager,
    _directory,
    _mount_id,
    _node,
    _private_directory,
    check_space,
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
    ResourceLimitExceeded,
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
from .telegram_api import (
    MAX_TELEGRAM_OBJECT_BYTES,
    TelegramAPISettings,
    TelegramBotAPI,
    TelegramDestinationError,
    TelegramFile,
    TelegramUploadUncertain,
)

_AGE_HEADER = b"age-encryption.org/v1\n"
_CACHE_ID = ".telega-cache-id"
_DOCUMENTS = "/telegram/documents"
_FILE_NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,254}")
_METADATA = (
    (MetadataObject.INDEX, _METADATA_LIMIT),
    (MetadataObject.SIGNATURE, MAX_SIGNATURE_BYTES),
    (MetadataObject.MANIFEST, _METADATA_LIMIT),
)


class TelegramVerification(StrEnum):
    ACKNOWLEDGED = "upload_acknowledged"
    CACHED = "cached_bytes_verified"
    INDEPENDENT = "independently_retrieved_bytes_verified"
    REMOTE_SNAPSHOT = "snapshot_remotely_verified"
    RESTORE_TESTED = "restore_tested"


@dataclass(frozen=True, slots=True)
class TelegramObjectReceipt:
    snapshot: SnapshotIdentity
    object: ObjectSpec
    chat_id: int = field(repr=False)
    bot_id: int = field(repr=False)
    message_id: int
    file: TelegramFile
    verification: TelegramVerification = TelegramVerification.ACKNOWLEDGED


@dataclass(frozen=True, slots=True)
class TelegramSnapshotReceipt:
    """A caller-retained snapshot locator. The original signature still authenticates it."""

    identity: SnapshotIdentity
    upload_cache_id: UUID
    objects: tuple[TelegramObjectReceipt, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "receipt_version": 1,
            "identity": self.identity.to_dict(),
            "upload_cache_id": str(self.upload_cache_id),
            "objects": [
                {
                    "object_id": str(item.object.object_id),
                    **item.object.integrity.to_dict(),
                    "chat_id": item.chat_id,
                    "bot_id": item.bot_id,
                    "message_id": item.message_id,
                    "file_id": item.file.file_id,
                    "file_unique_id": item.file.file_unique_id,
                }
                for item in self.objects
            ],
        }

    @classmethod
    def from_dict(cls, value: dict[str, object]) -> "TelegramSnapshotReceipt":
        try:
            version = value.get("receipt_version")
            if type(version) is not int or version != 1:
                raise ValueError
            identity = SnapshotIdentity.from_dict(value.get("identity"))
            cache_id = _uuid(value.get("upload_cache_id"), (4,))
            items = value.get("objects")
            if not isinstance(items, list) or not items:
                raise ValueError
            receipts = []
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError
                chat_id, bot_id, message_id = (
                    item.get(name) for name in ("chat_id", "bot_id", "message_id")
                )
                file_id, unique_id = item.get("file_id"), item.get("file_unique_id")
                if not isinstance(file_id, str) or not isinstance(unique_id, str):
                    raise ValueError
                integrity = ArchiveIntegrity.from_dict(item)
                receipts.append(
                    TelegramObjectReceipt(
                        identity,
                        ObjectSpec(
                            ObjectId(_uuid(item.get("object_id"), (4, 5))), integrity
                        ),
                        _receipt_integer(chat_id, negative=True),
                        _receipt_integer(bot_id),
                        _receipt_integer(message_id),
                        TelegramFile(file_id, unique_id, integrity.size_bytes),
                    )
                )
            return cls(identity, cache_id, tuple(receipts))
        except (ValueError, ProviderError):
            raise IntegrityError("Invalid Telegram snapshot receipt.") from None


@dataclass(frozen=True, slots=True)
class TelegramRemoteVerification:
    identity: SnapshotIdentity
    upload_cache_id: UUID
    retrieval_cache_id: UUID
    verified_at: datetime
    objects: tuple[ObjectSpec, ...]
    object_verification: TelegramVerification = TelegramVerification.INDEPENDENT
    snapshot_verification: TelegramVerification = TelegramVerification.REMOTE_SNAPSHOT


class TelegramStorageProvider:
    """Transfer Telegram documents and record their acknowledgements."""

    def __init__(
        self,
        api: TelegramBotAPI,
        *,
        cache_directory: Path,
        staging_directory: Path,
        api_files_directory: str = "/telegram/files",
        storage: StorageManager | None = None,
        maximum_object_bytes: int = MAX_TELEGRAM_OBJECT_BYTES,
        receipts: Iterable[TelegramSnapshotReceipt] = (),
        record_receipt: Callable[[TelegramObjectReceipt], None] | None = None,
    ) -> None:
        if (
            type(maximum_object_bytes) is not int
            or not 0 < maximum_object_bytes <= MAX_TELEGRAM_OBJECT_BYTES
        ):
            raise ResourceLimitExceeded(
                "The object size limit exceeds the local Bot API limit."
            )
        self._files = _absolute_api_directory(api_files_directory)
        self._api = api
        self._cache = cache_directory.absolute()
        self._staging = staging_directory.absolute()
        self._storage = storage or StorageManager()
        self._maximum = maximum_object_bytes
        self._record_receipt = record_receipt
        self._lock = Lock()
        self._active: set[SnapshotIdentity] = set()
        self._uncertain: set[SnapshotIdentity] = set()
        self._partial: dict[
            SnapshotIdentity, dict[ObjectId, TelegramObjectReceipt]
        ] = {}
        self._published: dict[SnapshotIdentity, TelegramSnapshotReceipt] = {}
        for receipt in receipts:
            self._validate_receipts(receipt)
            if receipt.identity in self._published:
                raise AlreadyExists("Duplicate Telegram snapshot receipt.")
            self._published[receipt.identity] = receipt

    @classmethod
    def from_environment(
        cls,
        environment: Mapping[str, str],
        *,
        receipts: Iterable[TelegramSnapshotReceipt] = (),
        storage: StorageManager | None = None,
    ) -> "TelegramStorageProvider":
        settings = TelegramAPISettings.from_environment(environment)
        return cls(
            TelegramBotAPI(settings),
            cache_directory=Path(
                environment.get("TELEGA_TELEGRAM_CACHE_DIR", _DOCUMENTS)
            ),
            staging_directory=Path(
                environment.get("TELEGA_BACKUP_TEMP_DIR", "/staging")
            ),
            api_files_directory=environment.get(
                "TELEGA_TELEGRAM_API_FILES_DIR", "/telegram/files"
            ),
            receipts=receipts,
            storage=storage,
        )

    @property
    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(False, False, False, False)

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
        _check_transfer_cancelled(cancelled)
        index = _authenticate_envelope(envelope, identity, trusted_keys, cancelled)
        specs = self._specs(index, envelope)
        prefixes = _age_prefixes(index)
        with (
            self._reserve_identity(identity),
            _provider_failures(),
            _directory(self._cache) as cache,
            _directory(self._staging) as staging,
        ):
            cache_id = _cache_id(cache)
            if os.path.samestat(os.fstat(cache), os.fstat(staging)):
                raise UnsafeStoragePath(
                    "Use application-owned staging outside the Telegram cache."
                )
            with self._storage.job(
                self._staging / str(uuid4()),
                check_location=partial(_exclude_cache, cache),
            ) as job:
                self._api.validate_destination(cancelled)
                transfer = _TelegramUpload(
                    self,
                    job,
                    cache,
                    cache_id,
                    index,
                    specs,
                    prefixes,
                    progress,
                    cancelled,
                )
                try:
                    for kind, data in _metadata_bytes(envelope).items():
                        transfer.send_metadata(metadata_object_id(identity, kind), data)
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
        receipt = self.snapshot_receipt(identity)
        with _provider_failures(), _directory(self._cache) as cache:
            _cache_id(cache)
            with self._open(
                cache, receipt, trusted_keys, progress, cancelled
            ) as reader:
                yield reader

    def discover_snapshots(
        self,
        repository_id: RepositoryId,
        server_id: ServerId,
        *,
        trusted_keys: Iterable[Path],
        cancelled: CancellationCheck | None = None,
    ) -> Iterator[SnapshotIdentity]:
        keys = tuple(trusted_keys)
        with self._lock:
            identities = tuple(self._published)
        for identity in identities:
            _check_transfer_cancelled(cancelled)
            if (
                identity.repository_id == repository_id
                and identity.server_id == server_id
            ):
                with self.open_snapshot(
                    identity, trusted_keys=keys, cancelled=cancelled
                ):
                    pass
                yield identity

    def snapshot_receipt(self, identity: SnapshotIdentity) -> TelegramSnapshotReceipt:
        with self._lock:
            receipt = self._published.get(identity)
        if receipt is None:
            raise ObjectNotFound(
                "No Telegram receipt is available for the requested snapshot."
            )
        return receipt

    def completed_upload_receipt(
        self, identity: SnapshotIdentity
    ) -> TelegramSnapshotReceipt:
        """Return evidence of a completed local transfer session for catalog publication."""
        receipt = self.snapshot_receipt(identity)
        with self._lock:
            if identity not in self._partial or identity in self._uncertain:
                raise IntegrityError(
                    "The catalog requires a completed upload from this transfer session."
                )
        return receipt

    def acknowledged_objects(
        self, identity: SnapshotIdentity
    ) -> tuple[TelegramObjectReceipt, ...]:
        """Return received object references, including those from incomplete uploads."""
        with self._lock:
            return tuple(self._partial.get(identity, {}).values())

    def verify_from_cold_server(
        self,
        identity: SnapshotIdentity,
        *,
        trusted_keys: Iterable[Path],
        fresh_server_confirmed: bool,
        progress: ProgressCallback | None = None,
        cancelled: CancellationCheck | None = None,
    ) -> TelegramRemoteVerification:
        """Verify on an operator-confirmed independent server with a fresh document cache."""
        if fresh_server_confirmed is not True:
            raise ProviderError(
                "Independent retrieval requires confirmation of fresh API state."
            )
        receipt = self.snapshot_receipt(identity)
        with _provider_failures(), _directory(self._cache) as cache:
            cache_id = _cache_id(cache)
            if cache_id == receipt.upload_cache_id or set(os.listdir(cache)) != {
                _CACHE_ID
            }:
                raise ProviderError(
                    "Independent retrieval requires a distinct, empty document cache."
                )
            with self._open(
                cache, receipt, trusted_keys, progress, cancelled
            ) as reader:
                for archive in reader.index.archives:
                    for _ in _archive_chunks(reader, archive):
                        pass
                _check_transfer_cancelled(cancelled)
                return TelegramRemoteVerification(
                    identity,
                    receipt.upload_cache_id,
                    cache_id,
                    datetime.now(UTC),
                    reader.objects,
                )

    @contextmanager
    def _reserve_identity(self, identity: SnapshotIdentity) -> Iterator[None]:
        with self._lock:
            if (
                identity in self._published
                or identity in self._partial
                or identity in self._uncertain
                or identity in self._active
            ):
                raise AlreadyExists(
                    "A Telegram upload already exists or needs reconciliation for this identity."
                )
            self._active.add(identity)
        try:
            yield
        finally:
            with self._lock:
                self._active.remove(identity)

    def _remember(self, receipt: TelegramObjectReceipt) -> None:
        with self._lock:
            self._partial.setdefault(receipt.snapshot, {})[receipt.object.object_id] = (
                receipt
            )
        if self._record_receipt is not None:
            try:
                self._record_receipt(receipt)
            except Exception:
                raise ProviderError(
                    "The acknowledged Telegram receipt could not be recorded."
                ) from None

    def _validate_receipts(
        self, receipt: TelegramSnapshotReceipt
    ) -> dict[ObjectId, TelegramObjectReceipt]:
        by_id = {}
        messages = set()
        for item in receipt.objects:
            self._check_reference(item)
            identifier = item.object.object_id
            if not isinstance(identifier, UUID) or identifier.version not in (4, 5):
                raise IntegrityError("Invalid Telegram object identity.")
            if (
                item.snapshot != receipt.identity
                or identifier in by_id
                or item.message_id in messages
            ):
                raise IntegrityError(
                    "A Telegram receipt contains duplicate or mismatched objects."
                )
            by_id[identifier] = item
            messages.add(item.message_id)
        if not by_id:
            raise IntegrityError("The Telegram snapshot receipt has no objects.")
        if (
            not isinstance(receipt.upload_cache_id, UUID)
            or receipt.upload_cache_id.version != 4
        ):
            raise IntegrityError("Invalid Telegram upload cache identity.")
        return by_id

    def _check_reference(self, item: TelegramObjectReceipt) -> None:
        settings = self._api.settings
        if item.chat_id != settings.chat_id or item.bot_id != settings.bot_id:
            raise TelegramDestinationError(
                "The receipt belongs to a different Telegram bot or channel."
            )
        if (
            item.file.size_bytes != item.object.integrity.size_bytes
            or item.message_id <= 0
        ):
            raise IntegrityError(
                "A Telegram receipt has inconsistent object or message metadata."
            )
        self._check_size(item.object.integrity.size_bytes)

    def _check_size(self, size: int) -> None:
        if not 0 < size <= self._maximum:
            raise ResourceLimitExceeded(
                "An object exceeds the configured Telegram document size limit."
            )

    def _specs(
        self, index: TransportIndex, envelope: SnapshotEnvelope
    ) -> dict[ObjectId, ObjectSpec]:
        if not envelope.encrypted_manifest.startswith(_AGE_HEADER):
            raise IntegrityError(
                "The signed snapshot manifest is not in the expected age format."
            )
        specs = {}
        for kind, data in _metadata_bytes(envelope).items():
            identifier = metadata_object_id(index.identity, kind)
            specs[identifier] = ObjectSpec(identifier, _integrity(data))
        for archive in index.archives:
            for part in archive.parts:
                identifier = ObjectId(part.part_id)
                specs[identifier] = ObjectSpec(identifier, part.integrity)
        for spec in specs.values():
            self._check_size(spec.integrity.size_bytes)
        return specs

    @contextmanager
    def _open(
        self,
        cache: int,
        receipt: TelegramSnapshotReceipt,
        trusted_keys: Iterable[Path | _PublicKey],
        progress: ProgressCallback | None,
        cancelled: CancellationCheck | None,
    ) -> Iterator["_TelegramDownload"]:
        records = self._validate_receipts(receipt)
        self._api.validate_destination(cancelled, posting=False)
        metadata = []
        for kind, limit in _METADATA:
            identifier = metadata_object_id(receipt.identity, kind)
            reference = _object_receipt(records, identifier)
            if reference.object.integrity.size_bytes > limit:
                raise IntegrityError(
                    "A Telegram metadata object exceeds the version 1 size limit."
                )
            with closing(self._read(cache, reference, cancelled)) as chunks:
                metadata.append(b"".join(chunks))
        envelope = SnapshotEnvelope(*metadata)
        index = _authenticate_envelope(
            envelope, receipt.identity, trusted_keys, cancelled
        )
        expected = self._specs(index, envelope)
        if expected != {
            identifier: item.object for identifier, item in records.items()
        }:
            raise IntegrityError(
                "Telegram receipt objects differ from the authenticated snapshot."
            )
        reader = _TelegramDownload(
            self, cache, index, envelope, records, progress, cancelled
        )
        try:
            yield reader
        finally:
            reader.close()

    def _read(
        self,
        cache: int,
        receipt: TelegramObjectReceipt,
        cancelled: CancellationCheck | None,
    ) -> Generator[bytes, None, None]:
        with _provider_failures():
            self._check_reference(receipt)
            spec = receipt.object
            with self._open_document(cache, receipt.file, cancelled) as stream:
                yield from _checked_chunks(
                    stream, spec.integrity, self._storage.policy.buffer_size, cancelled
                )

    @contextmanager
    def _open_document(
        self, cache: int, file: TelegramFile, cancelled: CancellationCheck | None
    ) -> Iterator[BinaryIO]:
        _check_transfer_cancelled(cancelled)
        self._check_size(file.size_bytes)
        check_space(
            cache, file.size_bytes, minimum=self._storage.policy.minimum_free_bytes
        )
        path = self._api.get_file(file, cancelled)
        name = _document_name(path, self._files, self._api.settings.bot_token)
        with _cache_file(cache, name) as stream:
            before = os.fstat(stream.fileno())
            if before.st_size != file.size_bytes:
                raise IntegrityError("The cached document has the wrong size.")
            yield stream
            _check_file_version(stream, before)


class _TelegramUpload:
    def __init__(
        self,
        provider: TelegramStorageProvider,
        job: StorageJob,
        cache: int,
        cache_id: UUID,
        index: TransportIndex,
        specs: dict[ObjectId, ObjectSpec],
        prefixes: dict[ObjectId, bytes],
        progress: ProgressCallback | None,
        cancelled: CancellationCheck | None,
    ) -> None:
        self._provider = provider
        self._job = job
        self._cache = cache
        self._cache_id = cache_id
        self._index = index
        self._specs = specs
        self._prefixes = prefixes
        self._progress = progress
        self._cancelled = cancelled
        self._uploaded: dict[ObjectId, TelegramObjectReceipt] = {}
        self._state = TransferState.UPLOADING
        self._total = sum(spec.integrity.size_bytes for spec in specs.values())
        self._verified = 0

    @property
    def state(self) -> TransferState:
        return self._state

    def send_metadata(self, identifier: ObjectId, data: bytes) -> None:
        with self._operation():
            self._send(
                self._specs[identifier],
                lambda: (
                    data[start : start + self._job.policy.buffer_size]
                    for start in range(0, len(data), self._job.policy.buffer_size)
                ),
            )

    def upload_object(self, object_id: ObjectId, source: BinaryIO) -> ArchiveIntegrity:
        with self._operation():
            if not isinstance(object_id, UUID) or object_id not in self._specs:
                raise ObjectNotFound(
                    "The requested object is absent from the signed upload."
                )
            if object_id in self._uploaded:
                raise AlreadyExists(
                    "This Telegram object has already been acknowledged."
                )
            spec = self._specs[object_id]
            prefix = self._prefixes.get(object_id, b"")
            with _prepared_source(
                source, spec.integrity, prefix, self._job, self._cancelled
            ) as reader:
                self._send(spec, reader)
        return spec.integrity

    def _send(self, spec: ObjectSpec, read: Callable[[], Iterable[bytes]]) -> None:
        provider = self._provider
        check_space(
            self._cache,
            spec.integrity.size_bytes,
            minimum=provider._storage.policy.minimum_free_bytes,
        )

        def send() -> Iterator[bytes]:
            processed = 0
            for chunk in read():
                _check_transfer_cancelled(self._cancelled)
                yield chunk
                processed += len(chunk)
                self._report(processed, spec.integrity.size_bytes, spec.object_id)

        message_id, file = provider._api.send_document(spec, send, self._cancelled)
        receipt = TelegramObjectReceipt(
            self._index.identity,
            spec,
            provider._api.settings.chat_id,
            provider._api.settings.bot_id,
            message_id,
            file,
        )
        self._uploaded[spec.object_id] = receipt
        provider._remember(receipt)

    def publish(self) -> TransportIndex:
        with self._operation():
            if self._uploaded.keys() != self._specs.keys():
                raise IntegrityError(
                    "The Telegram upload is missing required signed documents."
                )
            self._state = TransferState.VERIFYING
            self._report(0, self._total)
            for kind, _ in _METADATA:
                for _ in self._verify_object(
                    metadata_object_id(self._index.identity, kind)
                ):
                    pass
            for archive in self._index.archives:
                digest = hashlib.sha256()
                for part in archive.parts:
                    for chunk in self._verify_object(ObjectId(part.part_id)):
                        digest.update(chunk)
                if digest.hexdigest() != archive.ciphertext.sha256:
                    raise IntegrityError(
                        "The cached archive fails signed aggregate verification."
                    )
            receipt = TelegramSnapshotReceipt(
                self._index.identity, self._cache_id, tuple(self._uploaded.values())
            )
            self._provider._validate_receipts(receipt)
            self._state = TransferState.VERIFIED
            self._report(self._total, self._total)
            _check_transfer_cancelled(self._cancelled)
            with self._provider._lock:
                self._provider._published[self._index.identity] = receipt
            self._state = TransferState.COMPLETE
            self._report(self._total, self._total)
        return self._index

    def _verify_object(self, object_id: ObjectId) -> Iterator[bytes]:
        receipt = self._uploaded[object_id]
        with closing(
            self._provider._read(self._cache, receipt, self._cancelled)
        ) as chunks:
            yield from chunks
        verified = replace(receipt, verification=TelegramVerification.CACHED)
        self._uploaded[object_id] = verified
        self._provider._remember(verified)
        self._verified += receipt.object.integrity.size_bytes
        self._report(self._verified, self._total)

    @contextmanager
    def _operation(self) -> Iterator[None]:
        if self._state is not TransferState.UPLOADING:
            raise ProviderError("The Telegram upload is outside its active phase.")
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
        if isinstance(error, TelegramUploadUncertain):
            with self._provider._lock:
                self._provider._uncertain.add(self._index.identity)
            self._state = TransferState.UNCERTAIN
        elif isinstance(error, TransferCancelled):
            self._state = TransferState.CANCELLED
        else:
            self._state = TransferState.FAILED
        self._report(self._verified, self._total)

    def close(self) -> None:
        if self._state is TransferState.UPLOADING:
            self.fail(TransferCancelled("The Telegram upload was closed."))

    def _report(
        self, count: int, total: int, object_id: ObjectId | None = None
    ) -> None:
        _emit(
            self._progress,
            TransferProgress(
                self._index.identity, self._state, count, total, object_id
            ),
        )


class _TelegramDownload:
    def __init__(
        self,
        provider: TelegramStorageProvider,
        cache: int,
        index: TransportIndex,
        envelope: SnapshotEnvelope,
        objects: dict[ObjectId, TelegramObjectReceipt],
        progress: ProgressCallback | None,
        cancelled: CancellationCheck | None,
    ) -> None:
        self._provider = provider
        self._cache = cache
        self._index = index
        self._envelope = envelope
        self._objects = objects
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
        return tuple(item.object for item in self._objects.values())

    def check_recovery_location(
        self, destination: int, staging: int, registry: int | None
    ) -> None:
        if not self._active:
            raise ProviderError("The Telegram download session has closed.")
        _exclude_cache(self._cache, destination, staging, registry)

    def close(self) -> None:
        self._active = False

    @contextmanager
    def download_object(self, object_id: ObjectId) -> Iterator[Iterator[bytes]]:
        if not self._active:
            raise ProviderError("The Telegram download session has closed.")
        reference = _object_receipt(self._objects, object_id)
        size = reference.object.integrity.size_bytes
        processed = 0
        complete = False

        def report(state: TransferState) -> None:
            _emit(
                self._progress,
                TransferProgress(
                    self._index.identity, state, processed, size, object_id
                ),
            )

        def read() -> Generator[bytes, None, None]:
            nonlocal processed, complete
            if not self._active:
                raise ProviderError("The Telegram download session has closed.")
            with closing(
                self._provider._read(self._cache, reference, self._cancelled)
            ) as source:
                for chunk in source:
                    processed += len(chunk)
                    report(TransferState.DOWNLOADING)
                    yield chunk
            complete = True
            report(TransferState.VERIFIED)

        try:
            with closing(read()) as chunks:
                yield chunks
            if not complete:
                raise ProviderError(
                    "Consume the entire Telegram object before using its bytes."
                )
        except TransferCancelled:
            report(TransferState.CANCELLED)
            raise
        except BaseException:
            report(TransferState.FAILED)
            raise
        else:
            report(TransferState.COMPLETE)


def _object_receipt(
    records: dict[ObjectId, TelegramObjectReceipt], identifier: ObjectId
) -> TelegramObjectReceipt:
    if not isinstance(identifier, UUID) or identifier not in records:
        raise ObjectNotFound(
            "The Telegram receipt does not contain the requested object."
        )
    return records[identifier]


def _metadata_bytes(envelope: SnapshotEnvelope) -> dict[MetadataObject, bytes]:
    return {
        MetadataObject.INDEX: envelope.index,
        MetadataObject.SIGNATURE: envelope.signature,
        MetadataObject.MANIFEST: envelope.encrypted_manifest,
    }


def _age_prefixes(index: TransportIndex) -> dict[ObjectId, bytes]:
    prefixes = {}
    for archive in index.archives:
        offset = 0
        for part in archive.parts:
            end = offset + part.integrity.size_bytes
            prefixes[ObjectId(part.part_id)] = _AGE_HEADER[offset:end]
            offset = end
            if offset >= len(_AGE_HEADER):
                break
        else:
            raise IntegrityError(
                "The encrypted archive is too short for the age header."
            )
    return prefixes


def _checked_chunks(
    stream: BinaryIO,
    expected: ArchiveIntegrity,
    buffer_size: int,
    cancelled: CancellationCheck | None,
    prefix: bytes = b"",
) -> Iterator[bytes]:
    digest = hashlib.sha256()
    count = 0
    while count < expected.size_bytes:
        _check_transfer_cancelled(cancelled)
        requested = min(buffer_size, expected.size_bytes - count)
        chunk = stream.read(requested)
        if not chunk or len(chunk) > requested:
            raise IntegrityError("The document differs from its signed size.")
        if prefix and count < len(prefix):
            expected_header = prefix[count : count + len(chunk)]
            if not chunk.startswith(expected_header):
                raise IntegrityError(
                    "Selected document data does not have its expected age header."
                )
        digest.update(chunk)
        count += len(chunk)
        yield chunk
    _check_transfer_cancelled(cancelled)
    if stream.read(1) or digest.hexdigest() != expected.sha256:
        raise IntegrityError("The document differs from its signed size or SHA-256.")


@contextmanager
def _prepared_source(
    source: BinaryIO,
    expected: ArchiveIntegrity,
    prefix: bytes,
    job: StorageJob,
    cancelled: CancellationCheck | None,
) -> Iterator[Callable[[], Iterable[bytes]]]:
    """Verify a private regular file in place, or stage one non-seekable object."""
    buffer_size = job.policy.buffer_size
    with ExitStack() as opened:
        prepared: BinaryIO
        stable = _source_version(source)
        if stable is None:
            job.preflight(expected.size_bytes)
            options = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            fd = os.open(job.path, options, 0o600)
            # Let managed staging handle failure cleanup if the path is substituted.
            opened.callback(_remove_spool, job.path, os.fstat(fd))
            prepared = opened.enter_context(os.fdopen(fd, "w+b"))
            for chunk in _checked_chunks(
                source, expected, buffer_size, cancelled, prefix
            ):
                job.write(prepared, chunk)
            prepared.flush()
            before = os.fstat(prepared.fileno())
            start = 0
        else:
            start, before = stable
            prepared = source
            for _ in _checked_chunks(
                prepared, expected, buffer_size, cancelled, prefix
            ):
                pass
            _check_file_version(prepared, before)

        def replay() -> Iterator[bytes]:
            _check_file_version(prepared, before)
            prepared.seek(start)
            yield from _checked_chunks(
                prepared, expected, buffer_size, cancelled, prefix
            )
            _check_file_version(prepared, before)

        yield replay


def _source_version(stream: BinaryIO) -> tuple[int, os.stat_result] | None:
    try:
        state = os.fstat(stream.fileno())
        if (
            stat.S_ISREG(state.st_mode)
            and state.st_uid == os.geteuid()
            and state.st_nlink == 1
            and not state.st_mode & 0o077
            and stream.seekable()
        ):
            return stream.tell(), state
    except (OSError, ValueError):
        pass
    return None


def _check_file_version(stream: BinaryIO, before: os.stat_result) -> None:
    if not _same_version(before, os.fstat(stream.fileno())):
        raise IntegrityError("The document changed during transfer.")


def _remove_spool(path: Path, created: os.stat_result) -> None:
    if os.path.samestat(created, path.stat(follow_symlinks=False)):
        path.unlink()


def _absolute_api_directory(value: str) -> str:
    path = PurePosixPath(value)
    if (
        path == PurePosixPath("/")
        or not path.is_absolute()
        or path.as_posix() != value
        or any(not _FILE_NAME.fullmatch(part) for part in path.parts[1:])
    ):
        raise UnsafeStoragePath(
            "The API files directory must be a normalized absolute path."
        )
    return value


def _document_name(path: str, files_directory: str, credential: str) -> str:
    for prefix in (
        f"{_DOCUMENTS}/",
        f"{files_directory}/documents/",
        f"{files_directory}/{credential}/documents/",
        f"{files_directory}/{credential.replace(':', '~')}/documents/",
    ):
        if path.startswith(prefix):
            name = path[len(prefix) :]
            if _FILE_NAME.fullmatch(name):
                return name
    raise UnsafeStoragePath("The API returned a path outside its document cache.")


@contextmanager
def _cache_file(cache: int, name: str) -> Iterator[BinaryIO]:
    with ExitStack() as opened:
        try:
            node, state = opened.enter_context(_node(cache, name, _mount_id(cache)))
        except FileNotFoundError:
            raise ObjectNotFound(
                "The API document is absent from the shared cache."
            ) from None
        except (OSError, ArchiveError):
            raise UnsafeStoragePath(
                "A document cache file is missing or unsafe."
            ) from None
        if not stat.S_ISREG(state.st_mode):
            raise UnsafeStoragePath(
                "A document cache entry must be a private regular file."
            )
        with os.fdopen(
            os.open(_fd_path(node), os.O_RDONLY | os.O_NONBLOCK), "rb"
        ) as stream:
            yield stream


def _cache_id(cache: int) -> UUID:
    if not _private_directory(cache):
        raise UnsafeStoragePath("Use an owner-only Telegram document cache mount.")
    try:
        with _cache_file(cache, _CACHE_ID) as marker:
            value = marker.read(38).decode("ascii").rstrip("\n")
        return _uuid(value, (4,))
    except (ValueError, ObjectNotFound, UnsafeStoragePath):
        raise UnsafeStoragePath(
            "The Telegram document cache identity is missing or invalid."
        ) from None


def _exclude_cache(cache: int, *locations: int | None) -> None:
    cache_path = Path(os.readlink(_fd_path(cache)))
    for location in locations:
        if location is not None and (
            Path(os.readlink(_fd_path(location))).is_relative_to(cache_path)
            or os.path.samestat(os.fstat(cache), os.fstat(location))
        ):
            raise UnsafeStoragePath(
                "Use application-owned staging outside the Telegram cache."
            )


def _uuid(value: object, versions: tuple[int, ...]) -> UUID:
    if not isinstance(value, str):
        raise ValueError
    identity = UUID(value)
    if str(identity) != value or identity.version not in versions:
        raise ValueError
    return identity


def _receipt_integer(value: object, *, negative: bool = False) -> int:
    if type(value) is not int or not 0 < (-value if negative else value) < 2**52:
        raise ValueError
    return value
