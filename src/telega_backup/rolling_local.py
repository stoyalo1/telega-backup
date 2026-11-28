"""Rolling upload into the local provider's private, independently readable store."""

import fcntl
import os
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from threading import Lock
from uuid import UUID, uuid5

from .archive_parts import _new_file, _same_version, _sync_file
from .catalog import CatalogObject, OpaqueLocation
from .local_storage import (
    LocalStorageProvider,
    _object_parent,
    _private_child,
    _read_envelope,
    _server,
)
from .manifests import SnapshotIdentity, TransportIndex
from .rolling_journal import RollingObject, _stored_file
from .snapshot_transfer import _provider_failures
from .storage import (
    StagingLayout,
    StoragePolicy,
    _fd_path,
    _has_marker,
    _initialize_directory,
    _marker,
    _mount_id,
    _walk,
    check_space,
    rename_noreplace,
    sync_published,
)
from .storage_provider import (
    AlreadyExists,
    CancellationCheck,
    IntegrityError,
    SnapshotEnvelope,
    TransferUncertain,
    UnsafeStoragePath,
    _check_transfer_cancelled,
)

_MARKER = ".rolling-owner"


@contextmanager
def local_rolling_target(
    provider: LocalStorageProvider, identity: SnapshotIdentity, *, create: bool = True
) -> Iterator["LocalRollingTarget"]:
    """Open an exclusive, durable incoming directory in the local provider."""
    if not isinstance(identity, SnapshotIdentity):
        raise IntegrityError("Supply the exact rolling snapshot identity.")
    name = str(identity.snapshot_id)
    incoming = f".rolling-{name}"
    with (
        _provider_failures(),
        provider._root() as root,
        _server(
            root, identity.repository_id, identity.server_id, create=create
        ) as server,
        ExitStack() as opened,
    ):
        if create:
            try:
                os.stat(name, dir_fd=server, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise AlreadyExists(
                    "The local provider already has this completed snapshot."
                )
            with _initialize_directory(server, incoming, _MARKER) as owner:
                with _private_child(owner, "payload", create=True):
                    pass
        owner = opened.enter_context(_private_child(server, incoming))
        if not _has_marker(owner, _MARKER, _marker(server, owner)):
            raise UnsafeStoragePath(
                "The local rolling destination ownership marker is invalid."
            )
        try:
            fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise TransferUncertain(
                "The local rolling destination is active."
            ) from None
        published = False
        try:
            payload = opened.enter_context(_private_child(owner, "payload"))
        except FileNotFoundError:
            if create:
                raise
            payload = opened.enter_context(_private_child(server, name))
            published = True
        yield LocalRollingTarget(
            identity, root, server, owner, payload, provider._storage.policy, published
        )


class LocalRollingTarget:
    independently_readable = True

    def __init__(
        self,
        identity: SnapshotIdentity,
        root: int,
        server: int,
        owner: int,
        payload: int,
        policy: StoragePolicy,
        published: bool,
    ) -> None:
        self.identity = identity
        self.protected_directories = (root, server)
        self._server = server
        self._owner = owner
        self._payload = payload
        self._policy = policy
        self._published = published
        self._directories = Lock()
        attributes = os.fstat(root)
        self.origin = uuid5(
            identity.snapshot_id,
            f"telega-local-rolling/{attributes.st_dev}/{attributes.st_ino}",
        )

    def reference(self, item: RollingObject) -> CatalogObject:
        item.require_identity(self.identity)
        return CatalogObject(
            item.spec, OpaqueLocation("local", f"{self.origin}_{item.spec.object_id}")
        )

    def put(
        self,
        item: RollingObject,
        chunks: Callable[[], Iterator[bytes]],
        cancelled: CancellationCheck | None,
    ) -> CatalogObject:
        if self._published:
            raise AlreadyExists(
                "The rolling snapshot is already visible in the local store."
            )
        with _provider_failures(), ExitStack() as opened:
            with self._directories:
                parent = opened.enter_context(
                    _object_parent(self._payload, item.path, create=True)
                )
            check_space(
                parent,
                item.spec.integrity.size_bytes,
                minimum=self._policy.minimum_free_bytes,
            )
            with _new_file(_fd_path(parent) / item.path[-1]) as output:
                for chunk in chunks():
                    _check_transfer_cancelled(cancelled)
                    check_space(
                        parent, len(chunk), minimum=self._policy.minimum_free_bytes
                    )
                    output.write(chunk)
                _sync_file(output)
            os.fsync(parent)
        return self.reference(item)

    @contextmanager
    def read(
        self,
        item: RollingObject,
        receipt: CatalogObject,
        upload_origin: UUID,
        cancelled: CancellationCheck | None,
    ) -> Iterator[Iterator[bytes]]:
        if upload_origin != self.origin or receipt != self.reference(item):
            raise IntegrityError(
                "The rolling receipt belongs to a different local object."
            )
        with _provider_failures(), _stored_file(self._payload, item) as (_, source):
            before = os.fstat(source.fileno())

            def chunks() -> Iterator[bytes]:
                while chunk := source.read(self._policy.buffer_size):
                    _check_transfer_cancelled(cancelled)
                    yield chunk

            yield chunks()
            if not _same_version(before, os.fstat(source.fileno())):
                raise IntegrityError(
                    "The stored object changed during independent readback."
                )

    def publish(
        self,
        index: TransportIndex,
        envelope: SnapshotEnvelope,
        receipts: tuple[CatalogObject, ...],
        upload_origin: UUID,
        cancelled: CancellationCheck | None,
    ) -> None:
        if index.identity != self.identity or upload_origin != self.origin:
            raise IntegrityError(
                "The signed snapshot belongs to a different rolling destination."
            )
        with _provider_failures():
            if _read_envelope(self._payload, cancelled) != envelope:
                raise IntegrityError(
                    "The stored metadata differs from the sealed snapshot."
                )
            os.fsync(self._payload)
            _check_transfer_cancelled(cancelled)
            if not self._published:
                # The ownership marker stays outside the standard version 1 payload.
                _walk(self._payload, _mount_id(self._owner), 1, StagingLayout.SNAPSHOT)
                rename_noreplace(
                    self._owner, "payload", self._server, str(self.identity.snapshot_id)
                )
                self._published = True
            sync_published(self._server, self._owner)
