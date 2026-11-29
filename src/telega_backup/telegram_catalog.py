"""Discover, publish and recover from authenticated Telegram catalog packages."""

from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from functools import partial
from pathlib import Path
from uuid import uuid4

from .catalog import (
    MAX_CATALOG_PACKAGE_BYTES,
    CatalogCheckpoint,
    CatalogConflict,
    CatalogFreshness,
    CatalogObject,
    CatalogSnapshot,
    CatalogVerification,
    RemoteCatalog,
    SignedCatalog,
    TelegramLocation,
    read_catalog_package,
    sign_catalog,
    verify_catalog,
)
from .catalog_journal import CatalogPublicationUncertain, _Journal, _Record
from .catalog_recovery import RecoveryConfiguration
from .errors import ArchiveError
from .manifests import ComponentId, SnapshotIdentity
from .signatures import _trusted_key
from .snapshot import _integrity
from .snapshot_transfer import _provider_failures, _recover_snapshot
from .storage import StorageManager, _directory, check_space
from .storage_provider import (
    CancellationCheck,
    IntegrityError,
    ObjectId,
    ObjectNotFound,
    ObjectSpec,
    ProgressCallback,
    ProviderError,
    ResourceLimitExceeded,
    TransferCancelled,
    _check_transfer_cancelled,
)
from .telegram_api import (
    PinnedCatalogDocument,
    TelegramDestinationError,
    TelegramFile,
    TelegramRejected,
    TelegramUnavailable,
    TelegramUploadUncertain,
)
from .telegram_storage import (
    TelegramObjectReceipt,
    TelegramRemoteVerification,
    TelegramSnapshotReceipt,
    TelegramStorageProvider,
    TelegramVerification,
    _cache_id,
    _exclude_cache,
    _TelegramDownload,
)

CatalogSource = bytes | Path | CatalogObject | None


@dataclass(frozen=True, slots=True)
class CatalogSelection:
    signed: SignedCatalog
    freshness: CatalogFreshness
    reference: CatalogObject | None


@dataclass(frozen=True, slots=True)
class CatalogRecovery:
    paths: tuple[Path, ...] = field(repr=False)
    checkpoint: CatalogCheckpoint
    freshness: CatalogFreshness


class CatalogPinState(StrEnum):
    MANUAL = "manual"
    PINNED = "pinned"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


@dataclass(frozen=True, slots=True)
class CatalogPublication:
    checkpoint: CatalogCheckpoint
    reference: CatalogObject
    pin: CatalogPinState


class TelegramCatalog:
    """Read one catalog scope with externally supplied trust and optional checkpoint."""

    def __init__(
        self, provider: TelegramStorageProvider, config: RecoveryConfiguration
    ) -> None:
        self._provider = provider
        self.config = config

    def discover_pinned(
        self, *, cancelled: CancellationCheck | None = None
    ) -> CatalogSelection:
        with _provider_failures(), _directory(self._provider._cache) as cache:
            _cache_id(cache)
            head, reference = self._read_pin(
                cache, self._provider._api.pinned_catalog(cancelled), cancelled
            )
            return self._select(
                head,
                reference,
                partial(self._fetch, cache, cancelled=cancelled),
                cancelled,
            )

    def discover_reference(
        self, reference: CatalogObject, *, cancelled: CancellationCheck | None = None
    ) -> CatalogSelection:
        with _provider_failures(), _directory(self._provider._cache) as cache:
            _cache_id(cache)
            self._destination(reference)
            self._provider._api.validate_destination(cancelled, posting=False)
            fetch = partial(self._fetch, cache, cancelled=cancelled)
            return self._select(
                self._authenticate(fetch(reference), cancelled),
                reference,
                fetch,
                cancelled,
            )

    def import_catalog(
        self,
        package: bytes | Path,
        *,
        fetch_predecessor: Callable[[CatalogObject], bytes] | None = None,
        cancelled: CancellationCheck | None = None,
    ) -> CatalogSelection:
        """Import an explicit package offline using a matching checkpoint or supplied predecessors."""
        with _provider_failures():
            data = (
                read_catalog_package(package) if isinstance(package, Path) else package
            )
            return self._select(
                self._authenticate(data, cancelled), None, fetch_predecessor, cancelled
            )

    def recover_snapshot(
        self,
        identity: SnapshotIdentity,
        output: Path,
        *,
        identity_file: Path,
        source: CatalogSource = None,
        fetch_predecessor: Callable[[CatalogObject], bytes] | None = None,
        component_ids: Iterable[ComponentId] | None = None,
        storage: StorageManager | None = None,
        progress: ProgressCallback | None = None,
        cancelled: CancellationCheck | None = None,
    ) -> CatalogRecovery:
        """Recover an independently selected identity using authenticated object locators."""
        with self.open_snapshot(
            identity,
            source=source,
            fetch_predecessor=fetch_predecessor,
            progress=progress,
            cancelled=cancelled,
        ) as (reader, selection):
            paths = _recover_snapshot(
                reader,
                output,
                identity_file=identity_file,
                component_ids=component_ids,
                storage=storage or StorageManager(),
                check_location=reader.check_recovery_location,
                cancelled=cancelled,
            )
        return CatalogRecovery(paths, selection.signed.checkpoint, selection.freshness)

    @contextmanager
    def open_snapshot(
        self,
        identity: SnapshotIdentity,
        *,
        source: CatalogSource = None,
        fetch_predecessor: Callable[[CatalogObject], bytes] | None = None,
        progress: ProgressCallback | None = None,
        cancelled: CancellationCheck | None = None,
    ) -> Iterator[tuple[_TelegramDownload, CatalogSelection]]:
        """Open an authenticated reader through a signed catalog for recovery planning or execution."""
        if not self.config.scope.contains(identity):
            raise CatalogConflict(
                "The requested snapshot belongs to a different repository or server."
            )
        if isinstance(source, (bytes, Path)):
            selection = self.import_catalog(
                source, fetch_predecessor=fetch_predecessor, cancelled=cancelled
            )
        else:
            reference = self.config.reference if source is None else source
            selection = (
                self.discover_reference(reference, cancelled=cancelled)
                if reference is not None
                else self.discover_pinned(cancelled=cancelled)
            )
        entry = next(
            (
                record
                for record in selection.signed.catalog.snapshots
                if record.identity == identity
            ),
            None,
        )
        if entry is None:
            raise ObjectNotFound(
                "The expected snapshot is absent from the authenticated catalog."
            )
        receipt = self._receipt(entry)
        with _provider_failures(), _directory(self._provider._cache) as cache:
            _cache_id(cache)
            with self._provider._open(
                cache, receipt, self.config.snapshot_keys, progress, cancelled
            ) as reader:
                yield reader, selection

    def _select(
        self,
        head: SignedCatalog,
        reference: CatalogObject | None,
        fetch: Callable[[CatalogObject], bytes] | None,
        cancelled: CancellationCheck | None,
    ) -> CatalogSelection:
        freshness = self.config.freshness(
            head, fetch_predecessor=fetch, cancelled=cancelled
        )
        return CatalogSelection(head, freshness, reference)

    def _authenticate(
        self, data: bytes, cancelled: CancellationCheck | None
    ) -> SignedCatalog:
        signed = verify_catalog(data, self.config.catalog_keys, cancelled=cancelled)
        if signed.catalog.scope != self.config.scope:
            raise CatalogConflict(
                "The catalog belongs to a different repository or server."
            )
        if signed.catalog.previous_package is not None:
            self._destination(signed.catalog.previous_package)
        for record in signed.catalog.snapshots:
            if record.upload_origin is None:
                raise IntegrityError(
                    "A Telegram snapshot requires its recorded upload origin."
                )
            messages = set()
            for item in record.objects:
                location = self._destination(item)
                if location.message_id in messages:
                    raise IntegrityError(
                        "A snapshot references the same Telegram message more than once."
                    )
                messages.add(location.message_id)
        return signed

    def _destination(self, item: CatalogObject) -> TelegramLocation:
        location = item.location
        settings = self._provider._api.settings
        if not isinstance(location, TelegramLocation) or (
            location.chat_id,
            location.bot_id,
        ) != (settings.chat_id, settings.bot_id):
            raise TelegramDestinationError(
                "A catalog object belongs to a different provider, channel or issuing bot."
            )
        self._provider._check_size(item.spec.integrity.size_bytes)
        return location

    def _receipt(self, record: CatalogSnapshot) -> TelegramSnapshotReceipt:
        if record.upload_origin is None:
            raise IntegrityError(
                "A Telegram snapshot requires its recorded upload origin."
            )
        objects = []
        for item in record.objects:
            location = self._destination(item)
            objects.append(
                TelegramObjectReceipt(
                    record.identity,
                    item.spec,
                    location.chat_id,
                    location.bot_id,
                    location.message_id,
                    TelegramFile(
                        location.file_id,
                        location.file_unique_id,
                        item.spec.integrity.size_bytes,
                    ),
                )
            )
        return TelegramSnapshotReceipt(
            record.identity, record.upload_origin, tuple(objects)
        )

    def _read_pin(
        self,
        cache: int,
        pin: PinnedCatalogDocument,
        cancelled: CancellationCheck | None,
    ) -> tuple[SignedCatalog, CatalogObject]:
        data = self._read_package(cache, pin.file, cancelled)
        signed = self._authenticate(data, cancelled)
        spec = ObjectSpec(ObjectId(pin.object_id), _integrity(data))
        return signed, self._object(spec, pin.message_id, pin.file)

    def _read_package(
        self, cache: int, file: TelegramFile, cancelled: CancellationCheck | None
    ) -> bytes:
        if file.size_bytes > MAX_CATALOG_PACKAGE_BYTES:
            raise ResourceLimitExceeded(
                "A Telegram catalog package exceeds the permitted size."
            )
        with self._provider._open_document(cache, file, cancelled) as stream:
            data = stream.read(file.size_bytes + 1)
            if len(data) != file.size_bytes:
                raise IntegrityError(
                    "The catalog package size differs from the Telegram document."
                )
            _check_transfer_cancelled(cancelled)
        return data

    def _fetch(
        self, cache: int, reference: CatalogObject, cancelled: CancellationCheck | None
    ) -> bytes:
        location = self._destination(reference)
        if reference.spec.object_id.version != 4:
            raise IntegrityError("Invalid catalog package object identity.")
        expected = reference.spec.integrity
        data = self._read_package(
            cache,
            TelegramFile(
                location.file_id, location.file_unique_id, expected.size_bytes
            ),
            cancelled,
        )
        if _integrity(data) != expected:
            raise IntegrityError(
                "The Telegram catalog package differs from its expected size or digest."
            )
        return data

    def _object(
        self, spec: ObjectSpec, message_id: int, file: TelegramFile
    ) -> CatalogObject:
        settings = self._provider._api.settings
        return CatalogObject(
            spec,
            TelegramLocation(
                settings.chat_id,
                message_id,
                settings.bot_id,
                file.file_id,
                file.file_unique_id,
            ),
        )


class TelegramCatalogWriter:
    """Append catalog generations through a single authoritative writer journal."""

    def __init__(
        self,
        catalog: TelegramCatalog,
        journal_directory: Path,
        *,
        storage: StorageManager | None = None,
    ) -> None:
        self._catalog = catalog
        self._journal = journal_directory.absolute()
        self._storage = storage or StorageManager()

    def publish_snapshot(
        self,
        identity: SnapshotIdentity,
        *,
        signing_key: Path,
        public_key: Path,
        initialize: bool = False,
        pin: bool = False,
        remote_verification: TelegramRemoteVerification | None = None,
        cancelled: CancellationCheck | None = None,
        _before_upload: Callable[[], None] | None = None,
    ) -> CatalogPublication:
        catalog = self._catalog
        provider = catalog._provider
        if not catalog.config.scope.contains(identity):
            raise CatalogConflict(
                "The requested snapshot belongs to a different repository or server."
            )
        _check_transfer_cancelled(cancelled)
        receipt = provider.completed_upload_receipt(identity)
        key = _trusted_key(public_key)
        if key not in catalog.config.catalog_keys:
            raise IntegrityError(
                "The catalog writer requires an independently configured signing public key."
            )
        with _provider_failures(), _directory(provider._cache) as cache:
            _cache_id(cache)
            with _Journal.acquire(
                self._journal,
                catalog.config.scope,
                self._storage,
                location_guard=partial(_exclude_cache, cache),
            ) as journal:
                head, pending = journal.records()
                if pending is not None:
                    raise CatalogPublicationUncertain()
                parent, reference = self._parent(head, cache, initialize, cancelled)
                snapshots = parent.catalog.snapshots if parent is not None else ()
                if any(record.identity == identity for record in snapshots):
                    raise CatalogConflict("The snapshot already exists in the catalog.")
                provider._api.validate_destination(cancelled, pinning=pin)
                with provider._open(
                    cache, receipt, catalog.config.snapshot_keys, None, cancelled
                ) as reader:
                    verification = _verification(
                        receipt, reader.objects, remote_verification
                    )
                now = datetime.now(UTC)
                if parent is not None:
                    now = max(now, parent.catalog.created_at)
                entry = CatalogSnapshot(
                    identity,
                    now,
                    tuple(_object_from_receipt(item) for item in receipt.objects),
                    verification,
                    receipt.upload_cache_id,
                )
                successor = RemoteCatalog(
                    catalog.config.scope,
                    parent.catalog.generation + 1 if parent else 1,
                    now,
                    key.fingerprint,
                    (*snapshots, entry),
                    parent.checkpoint.digest if parent else None,
                    reference,
                )
                signed = sign_catalog(
                    successor, signing_key, public_key, cancelled=cancelled
                )
                return self._publish_package(
                    journal, cache, signed, pin, cancelled, before_upload=_before_upload
                )

    def reconcile(
        self,
        reference: CatalogObject | None = None,
        *,
        cancelled: CancellationCheck | None = None,
    ) -> CatalogPublication:
        """Match the pending intent to the exact remote package without sending it again."""
        catalog = self._catalog
        with _provider_failures(), _directory(catalog._provider._cache) as cache:
            _cache_id(cache)
            with _Journal.acquire(
                self._journal,
                catalog.config.scope,
                self._storage,
                location_guard=partial(_exclude_cache, cache),
            ) as journal:
                _, pending = journal.records()
                if pending is None:
                    raise ObjectNotFound("The catalog journal has no pending upload.")
                selection = (
                    catalog.discover_pinned(cancelled=cancelled)
                    if reference is None
                    else catalog.discover_reference(reference, cancelled=cancelled)
                )
                found = selection.reference
                if (
                    found is None
                    or found.spec != pending.spec
                    or selection.signed.checkpoint != pending.checkpoint
                ):
                    raise CatalogConflict(
                        "The catalog package does not match the pending upload intent."
                    )
                _commit(journal, pending, found)
                return CatalogPublication(
                    pending.checkpoint, found, CatalogPinState.MANUAL
                )

    def _parent(
        self,
        head: _Record | None,
        cache: int,
        initialize: bool,
        cancelled: CancellationCheck | None,
    ) -> tuple[SignedCatalog | None, CatalogObject | None]:
        catalog = self._catalog
        api = catalog._provider._api
        fetch = partial(catalog._fetch, cache, cancelled=cancelled)
        try:
            document = api.pinned_catalog(cancelled)
        except ObjectNotFound:
            pinned, pin_reference = None, None
        else:
            pinned, pin_reference = catalog._read_pin(cache, document, cancelled)
        reference = head.reference if head is not None else catalog.config.reference
        if reference is None:
            parent, reference = pinned, pin_reference
        elif pinned is not None and reference == pin_reference:
            parent = pinned
        else:
            parent = catalog._authenticate(fetch(reference), cancelled)
        if head is not None and (
            parent is None or head.checkpoint != parent.checkpoint
        ):
            raise CatalogConflict(
                "The remote head differs from the acknowledged catalog journal."
            )
        if parent is None:
            if not initialize or catalog.config.checkpoint is not None:
                raise ObjectNotFound(
                    "Supply a known catalog head or explicitly initialize a new catalog."
                )
        else:
            if head is None and catalog.config.checkpoint is None:
                raise CatalogConflict(
                    "An independently trusted checkpoint is required to resume publication without the writer journal."
                )
            catalog._select(parent, reference, fetch, cancelled)
            if pinned is not None and (
                pinned.catalog.generation > parent.catalog.generation
                or (
                    pinned.catalog.generation == parent.catalog.generation
                    and pinned.checkpoint != parent.checkpoint
                )
            ):
                raise CatalogConflict(
                    "The private channel has a newer or conflicting pinned catalog."
                )
        return parent, reference

    def _publish_package(
        self,
        journal: _Journal,
        cache: int,
        signed: SignedCatalog,
        pin: bool,
        cancelled: CancellationCheck | None,
        *,
        before_upload: Callable[[], None] | None = None,
    ) -> CatalogPublication:
        catalog = self._catalog
        provider = catalog._provider
        data = signed.package()
        provider._check_size(len(data))
        check_space(
            cache, len(data), minimum=provider._storage.policy.minimum_free_bytes
        )
        spec = ObjectSpec(ObjectId(uuid4()), _integrity(data))
        intent = _Record(signed.checkpoint, spec)
        buffer_size = provider._storage.policy.buffer_size

        def chunks() -> Iterator[bytes]:
            for start in range(0, len(data), buffer_size):
                _check_transfer_cancelled(cancelled)
                yield data[start : start + buffer_size]

        _check_transfer_cancelled(cancelled)
        journal.start(intent)
        if before_upload is not None:
            try:
                before_upload()
            except BaseException:
                journal.clear(intent)
                raise
        try:
            message, file = provider._api.send_document(
                spec, chunks, cancelled, catalog=True
            )
        except TelegramUploadUncertain:
            raise CatalogPublicationUncertain() from None
        except (
            TelegramRejected,
            TelegramUnavailable,
            TelegramDestinationError,
            TransferCancelled,
        ):
            journal.clear(intent)
            raise
        reference = catalog._object(spec, message, file)
        _commit(journal, intent, reference)
        state = CatalogPinState.MANUAL
        if pin:
            try:
                provider._api.pin_catalog(message, cancelled)
            except TelegramUploadUncertain:
                state = CatalogPinState.UNCERTAIN
            except ProviderError:
                state = CatalogPinState.FAILED
            else:
                state = CatalogPinState.PINNED
        return CatalogPublication(intent.checkpoint, reference, state)


def _commit(journal: _Journal, intent: _Record, reference: CatalogObject) -> None:
    try:
        journal.commit(intent, reference)
    except (ArchiveError, OSError):
        raise CatalogPublicationUncertain(reference) from None


def _object_from_receipt(item: TelegramObjectReceipt) -> CatalogObject:
    return CatalogObject(
        item.object,
        TelegramLocation(
            item.chat_id,
            item.message_id,
            item.bot_id,
            item.file.file_id,
            item.file.file_unique_id,
        ),
    )


def _verification(
    receipt: TelegramSnapshotReceipt,
    objects: tuple[ObjectSpec, ...],
    independent: TelegramRemoteVerification | None,
) -> CatalogVerification:
    if independent is None:
        return (
            CatalogVerification.CACHED
            if all(
                item.verification is TelegramVerification.CACHED
                for item in receipt.objects
            )
            else CatalogVerification.ACKNOWLEDGED
        )
    if (
        independent.identity != receipt.identity
        or independent.upload_cache_id != receipt.upload_cache_id
        or independent.retrieval_cache_id == independent.upload_cache_id
        or independent.snapshot_verification is not TelegramVerification.REMOTE_SNAPSHOT
        or independent.object_verification is not TelegramVerification.INDEPENDENT
        or len(independent.objects) != len(objects)
        or set(independent.objects) != set(objects)
    ):
        raise IntegrityError(
            "Independent verification evidence differs from the completed upload."
        )
    return CatalogVerification.INDEPENDENT
