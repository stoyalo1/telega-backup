"""Move and recover signed version 1 snapshots through a storage provider."""

import errno
import hashlib
import os
from collections.abc import Callable, Generator, Iterable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from .archive import _fd_path, _open_directory
from .archive_parts import (
    _check_entries,
    _child_directory,
    _new_file,
    _part_name,
    _regular_file,
    _sync_file,
)
from .encrypted_archive import _recover_stream
from .errors import (
    ArchiveError,
    OutputExists,
    PublicationUncertain,
    StorageLimitExceeded,
)
from .manifests import ComponentId, SnapshotIdentity, TransportArchive, TransportIndex
from .signatures import MAX_SIGNATURE_BYTES, _PublicKey
from .snapshot import (
    _INDEX,
    _MANIFEST,
    _METADATA_LIMIT,
    _SIGNATURE,
    _archive_directories,
    _authenticate_index,
    _check_metadata_size,
    _decrypt_manifest,
    _read_metadata,
    _verify_encrypted_manifest,
)
from .storage import StagingLayout, StorageManager, _directory
from .storage_provider import (
    AlreadyExists,
    CancellationCheck,
    IntegrityError,
    ObjectId,
    ObjectNotFound,
    ProgressCallback,
    ProviderError,
    ResourceLimitExceeded,
    SnapshotDownload,
    SnapshotEnvelope,
    StorageProvider,
    TransferProgress,
    TransferState,
    TransferUncertain,
    UnsafeStoragePath,
    _check_transfer_cancelled,
)


def upload_snapshot(
    provider: StorageProvider,
    source: Path,
    *,
    trusted_keys: Iterable[Path],
    expected_identity: SnapshotIdentity | None = None,
    progress: ProgressCallback | None = None,
    cancelled: CancellationCheck | None = None,
) -> TransportIndex:
    """Transfer a published version 1 directory as its existing signed objects."""
    keys = tuple(trusted_keys)
    guard = _cancel_guard(cancelled)
    with _provider_failures(), _directory(source) as fd:
        guard()
        envelope = SnapshotEnvelope(
            _read_metadata(fd, _INDEX, _METADATA_LIMIT),
            _read_metadata(fd, _SIGNATURE, MAX_SIGNATURE_BYTES),
            _read_metadata(fd, _MANIFEST, _METADATA_LIMIT),
        )
        index = _authenticate_envelope(envelope, expected_identity, keys, cancelled)
        with provider.begin_upload(
            index.identity,
            envelope,
            trusted_keys=keys,
            progress=progress,
            cancelled=cancelled,
        ) as transfer:
            for archive, archive_fd in _archive_directories(fd, index.archives):
                _check_entries(
                    archive_fd,
                    {_part_name(part.part_id) for part in archive.parts},
                    "source archive",
                )
                for part in archive.parts:
                    guard()
                    with _regular_file(
                        _part_name(part.part_id), "source part", directory_fd=archive_fd
                    ) as stream:
                        transfer.upload_object(ObjectId(part.part_id), stream)
            return transfer.publish()


def _recover_snapshot(
    reader: SnapshotDownload,
    output: Path,
    *,
    identity_file: Path,
    component_ids: Iterable[ComponentId] | None,
    storage: StorageManager,
    check_location: Callable[[int, int, int | None], None],
    cancelled: CancellationCheck | None,
) -> tuple[Path, ...]:
    """Recover verified TAR payloads without staging an assembled archive."""
    guard = _cancel_guard(cancelled)
    with _provider_failures():
        manifest = _decrypt_manifest(
            reader.envelope.encrypted_manifest, identity_file, guard
        )
        reader.index.validate_against(manifest)
        selected = {item.component_id for item in manifest.components}
        if component_ids is not None:
            requested = set(component_ids)
            if not requested or not requested.issubset(selected):
                raise ObjectNotFound(
                    "Select at least one component present in the signed snapshot."
                )
            selected = requested
        payloads = {
            archive.archive_id: archive.payload
            for component in manifest.components
            if component.component_id in selected
            for archive in component.archives
        }
        recovered = []
        with storage.job(
            output, check_location=check_location, layout=StagingLayout.RECOVERY
        ) as job:
            job.preflight(sum(payload.size_bytes for payload in payloads.values()))
            job.path.mkdir(mode=0o700)
            with _open_directory(job.path) as root:
                for archive in reader.index.archives:
                    if archive.archive_id not in payloads:
                        continue
                    guard()
                    name = str(archive.component_id)
                    relative = Path(name) / f"{archive.archive_id}.tar"
                    (_fd_path(root) / name).mkdir(mode=0o700, exist_ok=True)
                    with (
                        _child_directory(root, name) as component,
                        _new_file(_fd_path(component) / relative.name) as target,
                        closing(_archive_chunks(reader, archive)) as chunks,
                    ):
                        _recover_stream(
                            chunks,
                            target,
                            identity_file,
                            payloads[archive.archive_id],
                            job,
                            guard,
                        )
                        _sync_file(target)
                        os.fsync(component)
                    recovered.append(output / relative)
                os.fsync(root)

            def ready() -> None:
                guard()
                check_location(job.destination_fd, job.staging_fd, None)

            job.publish(ready)
    return tuple(recovered)


def _archive_chunks(
    reader: SnapshotDownload,
    archive: TransportArchive,
    *,
    received: Callable[[ObjectId, int], None] | None = None,
) -> Generator[bytes, None, None]:
    digest = hashlib.sha256()
    size = 0
    for part in archive.parts:
        part_digest = hashlib.sha256()
        part_size = 0
        object_id = ObjectId(part.part_id)
        with reader.download_object(object_id) as chunks:
            for chunk in chunks:
                if type(chunk) is not bytes or not chunk:
                    raise IntegrityError(
                        "A provider returned an invalid ciphertext block."
                    )
                part_size += len(chunk)
                if part_size > part.integrity.size_bytes:
                    raise IntegrityError("A ciphertext part exceeds its signed size.")
                size += len(chunk)
                if size > archive.ciphertext.size_bytes:
                    raise IntegrityError(
                        "The archive ciphertext exceeds its signed size."
                    )
                digest.update(chunk)
                part_digest.update(chunk)
                if received is not None:
                    received(object_id, len(chunk))
                yield chunk
        if (
            part_size != part.integrity.size_bytes
            or part_digest.hexdigest() != part.integrity.sha256
        ):
            raise IntegrityError("A ciphertext part differs from its signed integrity.")
    if (
        size != archive.ciphertext.size_bytes
        or digest.hexdigest() != archive.ciphertext.sha256
    ):
        raise IntegrityError(
            "The archive ciphertext differs from the signed aggregate."
        )


def _authenticate_envelope(
    envelope: SnapshotEnvelope,
    identity: SnapshotIdentity | None,
    trusted_keys: Iterable[Path | _PublicKey],
    cancelled: CancellationCheck | None,
) -> TransportIndex:
    try:
        _check_metadata_size(envelope.index, _METADATA_LIMIT, "transport index")
        _check_metadata_size(envelope.signature, MAX_SIGNATURE_BYTES, "signature")
        _check_metadata_size(
            envelope.encrypted_manifest, _METADATA_LIMIT, "encrypted manifest"
        )
        index = _authenticate_index(
            envelope.index,
            envelope.signature,
            trusted_keys,
            identity,
            _cancel_guard(cancelled),
        )
        _verify_encrypted_manifest(envelope.encrypted_manifest, index)
    except ProviderError:
        raise
    except (ArchiveError, ValueError):
        raise IntegrityError(
            "The snapshot signature, identity or encrypted manifest did not verify."
        ) from None
    return index


def _cancel_guard(cancelled: CancellationCheck | None) -> CancellationCheck:
    def check() -> bool:
        _check_transfer_cancelled(cancelled)
        return False

    return check


def _emit(progress: ProgressCallback | None, event: TransferProgress) -> None:
    if progress is not None:
        try:
            progress(event)
        except Exception:
            if event.state not in (
                TransferState.COMPLETE,
                TransferState.CANCELLED,
                TransferState.FAILED,
                TransferState.UNCERTAIN,
            ):
                raise ProviderError("The transfer progress callback failed.") from None


@contextmanager
def _provider_failures() -> Iterator[None]:
    try:
        yield
    except ProviderError:
        raise
    except PublicationUncertain as error:
        raise TransferUncertain(str(error)) from None
    except OutputExists as error:
        raise AlreadyExists(str(error)) from None
    except StorageLimitExceeded as error:
        raise ResourceLimitExceeded(str(error)) from None
    except OSError as error:
        if error.errno in (errno.ENOSPC, errno.EDQUOT):
            raise ResourceLimitExceeded(
                "The provider filesystem is out of space or quota."
            ) from None
        if error.errno == errno.ENOENT:
            raise ObjectNotFound(
                "A required provider directory or object is missing."
            ) from None
        if error.errno in (errno.ELOOP, errno.ENOTDIR, errno.EXDEV):
            raise UnsafeStoragePath(
                "A provider path has an unsafe type or mount."
            ) from None
        if error.errno == errno.EEXIST:
            raise AlreadyExists(
                "A provider object or snapshot already exists."
            ) from None
        raise ProviderError("A provider filesystem operation failed.") from None
    except (ArchiveError, ValueError) as error:
        raise IntegrityError(
            str(error)
            if isinstance(error, ArchiveError)
            else "Invalid snapshot metadata."
        ) from None
