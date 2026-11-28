"""Telegram rolling uploads with sequential cold verification and catalog commit."""

import os
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from uuid import UUID

from .catalog import CatalogObject, CatalogVerification, TelegramLocation
from .manifests import SnapshotIdentity, TransportIndex
from .rolling import UploadRejected
from .rolling_journal import (
    RollingObject,
    RollingObjectState,
    RollingPhase,
    _TransferJournal,
)
from .snapshot_transfer import _provider_failures
from .storage import StorageManager, _directory, check_space
from .storage_provider import (
    AlreadyExists,
    CancellationCheck,
    IntegrityError,
    ObjectId,
    ObjectNotFound,
    SnapshotEnvelope,
    TransferCancelled,
    TransferUncertain,
    _check_transfer_cancelled,
)
from .telegram_api import (
    TelegramDestinationError,
    TelegramFile,
    TelegramRejected,
    TelegramUnavailable,
)
from .telegram_catalog import (
    CatalogPublication,
    TelegramCatalogWriter,
    _object_from_receipt,
)
from .telegram_storage import (
    _CACHE_ID,
    TelegramObjectReceipt,
    TelegramRemoteVerification,
    TelegramSnapshotReceipt,
    TelegramStorageProvider,
    TelegramVerification,
    _cache_id,
    _exclude_cache,
)


@contextmanager
def telegram_rolling_upload(
    provider: TelegramStorageProvider,
    identity: SnapshotIdentity,
    *,
    cancelled: CancellationCheck | None = None,
) -> Iterator["_TelegramRollingTarget"]:
    """Use the normal approved Bot API cache for uploads and retain local parts."""
    with (
        _provider_failures(),
        provider._reserve_identity(identity),
        _directory(provider._cache) as cache,
    ):
        origin = _cache_id(cache)
        provider._api.validate_destination(cancelled)
        yield _TelegramRollingTarget(provider, cache, identity, origin)


@contextmanager
def telegram_rolling_readback(
    provider: TelegramStorageProvider,
    workspace: Path,
    identity: SnapshotIdentity,
    *,
    fresh_server_confirmed: bool,
    storage: StorageManager | None = None,
    cancelled: CancellationCheck | None = None,
) -> Iterator["_TelegramRollingTarget"]:
    """Read through a sequentially provisioned API server and an empty cache."""
    if fresh_server_confirmed is not True:
        raise IntegrityError(
            "Confirm independently provisioned API state before cold retrieval."
        )
    with _TransferJournal.open(
        workspace, identity, storage or StorageManager()
    ) as journal:
        source = journal.head().upload_origin
        with _directory(provider._cache) as cache:
            _exclude_cache(cache, journal.root)
    with _provider_failures(), _directory(provider._cache) as cache:
        origin = _cache_id(cache)
        if origin == source or set(os.listdir(cache)) != {_CACHE_ID}:
            raise IntegrityError(
                "Rolling verification requires a distinct, initially empty document cache."
            )
        provider._api.validate_destination(cancelled, posting=False)
        yield _TelegramRollingTarget(
            provider, cache, identity, origin, readback_of=source
        )


class _TelegramRollingTarget:
    def __init__(
        self,
        provider: TelegramStorageProvider,
        cache: int,
        identity: SnapshotIdentity,
        origin: UUID,
        *,
        readback_of: UUID | None = None,
    ) -> None:
        self.identity = identity
        self.origin = origin
        self.protected_directories = (cache,)
        self._provider = provider
        self._cache = cache
        self._readback_of = readback_of
        self._retrieved: dict[ObjectId, TelegramObjectReceipt] = {}
        self._evidence: TelegramRemoteVerification | None = None
        self._lock = Lock()
        self._reserved_cache_bytes = 0

    @property
    def independently_readable(self) -> bool:
        return self._readback_of is not None

    def put(
        self,
        item: RollingObject,
        chunks: Callable[[], Iterator[bytes]],
        cancelled: CancellationCheck | None,
    ) -> CatalogObject:
        if self.independently_readable:
            raise UploadRejected(
                "Use the original upload session to send rolling documents."
            )
        item.require_identity(self.identity)
        size = item.spec.integrity.size_bytes
        self._provider._check_size(size)
        with self._lock:
            check_space(
                self._cache,
                self._reserved_cache_bytes + size,
                minimum=self._provider._storage.policy.minimum_free_bytes,
            )
            self._reserved_cache_bytes += size
        try:
            try:
                message, file = self._provider._api.send_document(
                    item.spec, chunks, cancelled
                )
            except (
                TelegramRejected,
                TelegramUnavailable,
                TelegramDestinationError,
            ) as error:
                raise UploadRejected(
                    "Telegram did not accept the rolling upload."
                ) from error
        finally:
            with self._lock:
                self._reserved_cache_bytes -= size
        settings = self._provider._api.settings
        return _object_from_receipt(
            TelegramObjectReceipt(
                self.identity,
                item.spec,
                settings.chat_id,
                settings.bot_id,
                message,
                file,
            )
        )

    @contextmanager
    def read(
        self,
        item: RollingObject,
        receipt: CatalogObject,
        upload_origin: UUID,
        cancelled: CancellationCheck | None,
    ) -> Iterator[Iterator[bytes]]:
        if self._readback_of != upload_origin or self.origin == upload_origin:
            raise IntegrityError(
                "The Telegram upload cache cannot verify rolling data."
            )
        item.require_identity(self.identity)
        location = receipt.location
        if receipt.spec != item.spec or not isinstance(location, TelegramLocation):
            raise IntegrityError(
                "The rolling reference does not describe a Telegram document."
            )
        record = TelegramObjectReceipt(
            self.identity,
            item.spec,
            location.chat_id,
            location.bot_id,
            location.message_id,
            TelegramFile(
                location.file_id,
                location.file_unique_id,
                item.spec.integrity.size_bytes,
            ),
            TelegramVerification.INDEPENDENT,
        )
        with closing(self._provider._read(self._cache, record, cancelled)) as stored:
            consumed = False

            def chunks() -> Iterator[bytes]:
                nonlocal consumed
                yield from stored
                consumed = True

            yield chunks()
            if not consumed:
                raise IntegrityError(
                    "Independent readback did not consume the complete document."
                )
        self._retrieved[item.spec.object_id] = record

    def publish(
        self,
        index: TransportIndex,
        envelope: SnapshotEnvelope,
        receipts: tuple[CatalogObject, ...],
        upload_origin: UUID,
        cancelled: CancellationCheck | None,
    ) -> None:
        if (
            not self.independently_readable
            or upload_origin != self._readback_of
            or index.identity != self.identity
        ):
            raise IntegrityError(
                "A cold verification session for this snapshot is required."
            )
        provider = self._provider
        records = tuple(
            self._retrieved.get(receipt.spec.object_id) for receipt in receipts
        )
        if any(item is None for item in records):
            raise IntegrityError(
                "Publication requires completed cold retrieval of every signed object."
            )
        verified = tuple(item for item in records if item is not None)
        if tuple(_object_from_receipt(item) for item in verified) != receipts:
            raise IntegrityError(
                "Cold retrieval differed from the rolling upload receipts."
            )
        receipt = TelegramSnapshotReceipt(self.identity, upload_origin, verified)
        by_id = provider._validate_receipts(receipt)
        if provider._specs(index, envelope) != {
            key: item.object for key, item in by_id.items()
        }:
            raise IntegrityError(
                "Cold retrieval differs from the signed version 1 snapshot."
            )
        _check_transfer_cancelled(cancelled)
        with provider._lock:
            existing = provider._published.get(self.identity)
            if (
                (existing is not None and existing != receipt)
                or self.identity in provider._active
                or self.identity in provider._uncertain
            ):
                raise AlreadyExists(
                    "The Telegram provider already tracks this snapshot."
                )
            provider._partial[self.identity] = by_id
            provider._published[self.identity] = receipt
        self._evidence = TelegramRemoteVerification(
            self.identity,
            upload_origin,
            self.origin,
            datetime.now(UTC),
            tuple(item.object for item in verified),
        )


def publish_rolling_telegram_catalog(
    workspace: Path,
    target: _TelegramRollingTarget,
    writer: TelegramCatalogWriter,
    *,
    signing_key: Path,
    public_key: Path,
    initialize: bool = False,
    pin: bool = False,
    storage: StorageManager | None = None,
    cancelled: CancellationCheck | None = None,
) -> CatalogPublication:
    """Append the catalog only after the signed snapshot passed cold readback."""
    if target._provider is not writer._catalog._provider or target._evidence is None:
        raise IntegrityError(
            "Use the same independently verified session for catalog publication."
        )
    with _TransferJournal.open(
        workspace, target.identity, storage or StorageManager()
    ) as journal:
        head = journal.head()
        if head.phase is not RollingPhase.PUBLISHED:
            raise TransferUncertain(
                "Rolling catalog publication already started or verification is incomplete."
            )
        if head.upload_origin != target._evidence.upload_cache_id:
            raise IntegrityError(
                "Catalog evidence differs from the recorded upload origin."
            )

        def record_intent() -> None:
            journal.set_head(replace(head, phase=RollingPhase.CATALOG_PENDING))

        try:
            result = writer.publish_snapshot(
                target.identity,
                signing_key=signing_key,
                public_key=public_key,
                initialize=initialize,
                pin=pin,
                remote_verification=target._evidence,
                cancelled=cancelled,
                _before_upload=record_intent,
            )
        except (
            TelegramRejected,
            TelegramDestinationError,
            TelegramUnavailable,
            TransferCancelled,
        ):
            if journal.head().phase is RollingPhase.CATALOG_PENDING:
                journal.set_head(head)
            raise
        journal.set_head(
            replace(head, phase=RollingPhase.COMPLETE, catalog=result.reference)
        )
        return result


def reconcile_rolling_telegram_catalog(
    workspace: Path,
    identity: SnapshotIdentity,
    writer: TelegramCatalogWriter,
    *,
    reference: CatalogObject | None = None,
    storage: StorageManager | None = None,
    cancelled: CancellationCheck | None = None,
) -> CatalogObject:
    """Confirm the exact authenticated entry in an already posted catalog."""
    with _TransferJournal.open(
        workspace, identity, storage or StorageManager()
    ) as journal:
        head = journal.head()
        if head.phase is not RollingPhase.CATALOG_PENDING:
            raise IntegrityError(
                "There is no rolling catalog publication to reconcile."
            )
        catalog = writer._catalog
        selection = (
            catalog.discover_pinned(cancelled=cancelled)
            if reference is None
            else catalog.discover_reference(reference, cancelled=cancelled)
        )
        found = selection.reference
        if found is None:
            raise IntegrityError(
                "Supply the reference of the published Telegram catalog."
            )
        records = tuple(journal.parts())
        expected = {record.receipt for record in records}
        entry = next(
            (
                item
                for item in selection.signed.catalog.snapshots
                if item.identity == identity
            ),
            None,
        )
        if (
            not records
            or any(
                record.state is not RollingObjectState.VERIFIED for record in records
            )
            or entry is None
            or entry.upload_origin != head.upload_origin
            or entry.verification is not CatalogVerification.INDEPENDENT
            or set(entry.objects) != expected
        ):
            raise IntegrityError(
                "The authenticated catalog entry differs from the independently verified transfer."
            )
        try:
            writer.reconcile(found, cancelled=cancelled)
        except ObjectNotFound:
            # The catalog's own acknowledgement may have survived before rolling state advanced.
            pass
        journal.set_head(replace(head, phase=RollingPhase.COMPLETE, catalog=found))
        return found
