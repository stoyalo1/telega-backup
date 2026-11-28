"""Publish and verify signed local snapshots built from encrypted archives."""

import hashlib
import os
import subprocess  # nosec B404
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .archive import (
    _CANCELLATION_INTERVAL,
    ArchiveError,
    _check_cancelled,
    _check_output_path,
    _fd_path,
    _open_directory,
    _staged_output,
)
from .archive_parts import (
    DEFAULT_PART_SIZE,
    _check_entries,
    _child_directory,
    _new_file,
    _regular_file,
    _safe_error,
    _staged_directory,
    _sync_file,
    _verify_parts,
    split_archive,
)
from .encrypted_archive import EncryptedArchive, _Pipeline, _recipient_arguments, _tool
from .manifests import (
    ArchiveId,
    ArchiveIntegrity,
    BackupState,
    ComponentId,
    SnapshotIdentity,
    SnapshotManifest,
    TransportArchive,
    TransportIndex,
)
from .signatures import (
    MAX_SIGNATURE_BYTES,
    _sealed_input,
    _sign_index,
    _trusted_key,
    _verify_index_signature,
)

_INDEX = "transport.json"
_SIGNATURE = "transport.json.minisig"
_MANIFEST = "snapshot.json.age"
_METADATA_LIMIT = 64 * 1024 * 1024


def publish_snapshot(
    snapshot: SnapshotManifest,
    archives: Mapping[ArchiveId, tuple[Path, EncryptedArchive]],
    output: str | os.PathLike[str],
    *,
    recipients: Iterable[str],
    signing_key: str | os.PathLike[str],
    signing_public_key: str | os.PathLike[str],
    part_size: int | None = DEFAULT_PART_SIZE,
    cancelled: Callable[[], bool] | None = None,
) -> TransportIndex:
    """Publish the exact completed capture set as a single new directory."""
    if snapshot.state is not BackupState.COMPLETED:
        raise ArchiveError("Only a completed snapshot can be published.")
    supplied = dict(archives)
    expected = {
        item.archive_id for member in snapshot.components for item in member.archives
    }
    if supplied.keys() != expected:
        raise ArchiveError(
            "Supply every required archive and only the archives in the snapshot."
        )
    recipient_options = _recipient_arguments(recipients)
    signer = _trusted_key(signing_public_key)
    try:
        with _staged_directory(Path(output), cancelled) as staged:
            transport = []
            for component in snapshot.components:
                directory = staged / str(component.component_id)
                directory.mkdir(mode=0o700)
                for metadata in component.archives:
                    source, capture = supplied[metadata.archive_id]
                    if capture.archive != metadata:
                        raise ArchiveError(
                            "A supplied archive does not match its protected metadata."
                        )
                    archive = split_archive(
                        source,
                        directory / str(metadata.archive_id),
                        component_id=component.component_id,
                        archive_id=metadata.archive_id,
                        part_size=part_size,
                        expected=capture.ciphertext,
                        cancelled=cancelled,
                    )
                    transport.append(archive)
                with _open_directory(directory) as fd:
                    os.fsync(fd)

            encrypted = _encrypt_manifest(
                snapshot, staged / _MANIFEST, recipient_options, cancelled
            )
            index = TransportIndex(
                snapshot.identity, tuple(transport), encrypted, signer.fingerprint
            )
            index.validate_against(snapshot)
            message = index.to_json().encode("utf-8")
            _check_metadata_size(message, _METADATA_LIMIT, "transport index")
            with _new_file(staged / _INDEX) as stream:
                stream.write(message)
                _sync_file(stream)
            _sign_index(staged / _INDEX, staged / _SIGNATURE, signing_key, cancelled)
            with _open_directory(staged) as fd:
                signature = _read_metadata(fd, _SIGNATURE, MAX_SIGNATURE_BYTES)
            _verify_index_signature(message, signature, (signer,), cancelled)
    except (OSError, ValueError) as error:
        raise ArchiveError(
            f"Snapshot publication failed. {_safe_error(error)}"
        ) from None
    return index


def verify_snapshot(
    directory: str | os.PathLike[str],
    *,
    trusted_keys: Iterable[str | os.PathLike[str]],
    identity_file: str | os.PathLike[str],
    expected_identity: SnapshotIdentity | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> SnapshotManifest:
    """Check the signature, protected manifest and every required archive."""
    with _verified_snapshot_files(
        directory, trusted_keys, expected_identity, cancelled
    ) as (
        snapshot_fd,
        index,
        encrypted,
    ):
        manifest = _decrypt_manifest(encrypted, identity_file, cancelled)
        index.validate_against(manifest)
        components: dict[ComponentId, list[TransportArchive]] = {}
        for archive in index.archives:
            components.setdefault(archive.component_id, []).append(archive)
        _check_entries(
            snapshot_fd,
            {_INDEX, _SIGNATURE, _MANIFEST, *map(str, components)},
            "snapshot",
        )
        for component, archives in components.items():
            with _child_directory(snapshot_fd, str(component)) as component_fd:
                _check_entries(
                    component_fd,
                    {str(archive.archive_id) for archive in archives},
                    "snapshot component",
                )
                for archive in archives:
                    with _child_directory(
                        component_fd, str(archive.archive_id)
                    ) as archive_fd:
                        _verify_parts(archive_fd, archive, None, cancelled)
        _check_cancelled(cancelled)
        return manifest


def reassemble_archive(
    directory: str | os.PathLike[str],
    archive_id: ArchiveId,
    output: str | os.PathLike[str],
    *,
    trusted_keys: Iterable[str | os.PathLike[str]],
    expected_identity: SnapshotIdentity | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> ArchiveIntegrity:
    """Publish ciphertext only after verifying the signed order and every byte."""
    with _verified_snapshot_files(
        directory, trusted_keys, expected_identity, cancelled
    ) as (
        snapshot_fd,
        index,
        _,
    ):
        archive = next(
            (item for item in index.archives if item.archive_id == archive_id), None
        )
        if archive is None:
            raise ArchiveError(
                "The requested archive is absent from the signed snapshot index."
            )
        output_path = Path(output)
        with (
            _open_directory(output_path.parent.resolve(strict=True)) as output_fd,
            _child_directory(snapshot_fd, str(archive.component_id)) as component_fd,
            _child_directory(component_fd, str(archive.archive_id)) as archive_fd,
        ):
            _check_output_path(snapshot_fd, output_fd)
            with _staged_output(
                output_fd, output_path.name, cancelled, source_fd=snapshot_fd
            ) as (
                staging,
                _,
            ):
                return _verify_parts(archive_fd, archive, staging, cancelled)


@contextmanager
def _verified_snapshot_files(
    directory: str | os.PathLike[str],
    trusted_keys: Iterable[str | os.PathLike[str]],
    expected_identity: SnapshotIdentity | None,
    cancelled: Callable[[], bool] | None,
) -> Iterator[tuple[int, TransportIndex, bytes]]:
    _check_cancelled(cancelled)
    try:
        with _open_directory(Path(directory)) as fd:
            signature = _read_metadata(fd, _SIGNATURE, MAX_SIGNATURE_BYTES)
            message = _read_metadata(fd, _INDEX, _METADATA_LIMIT)
            signer = _verify_index_signature(
                message,
                signature,
                tuple(_trusted_key(path) for path in trusted_keys),
                cancelled,
            )
            index = TransportIndex.from_json(message.decode("utf-8"))
            if index.signing_key_id != signer or index.encrypted_manifest is None:
                raise ArchiveError(
                    "The transport index is missing authenticated manifest or signing key metadata."
                )
            if expected_identity is not None and index.identity != expected_identity:
                raise ArchiveError(
                    "The authenticated snapshot has a different identity."
                )
            encrypted = _read_metadata(fd, _MANIFEST, _METADATA_LIMIT)
            if _integrity(encrypted) != index.encrypted_manifest:
                raise ArchiveError(
                    "The encrypted snapshot manifest failed integrity verification."
                )
            yield fd, index, encrypted
    except (OSError, ValueError) as error:
        raise ArchiveError(
            f"Snapshot verification failed. {_safe_error(error)}"
        ) from None


def _encrypt_manifest(
    snapshot: SnapshotManifest,
    output: Path,
    recipients: list[str],
    cancelled: Callable[[], bool] | None,
) -> ArchiveIntegrity:
    data = snapshot.to_json().encode("utf-8")
    _check_metadata_size(data, _METADATA_LIMIT, "snapshot manifest")
    with (
        _sealed_input(data) as source,
        _new_file(output) as encrypted,
        ExitStack() as children,
    ):
        pipeline = _Pipeline(children, cancelled)
        pipeline.start(
            "age manifest encryption",
            [_tool("age"), "--encrypt", *recipients, "--", "-"],
            stdin=source,
            stdout=encrypted,
        )
        pipeline.wait()
        _sync_file(encrypted)
    with _open_directory(output.parent) as fd:
        return _integrity(_read_metadata(fd, output.name, _METADATA_LIMIT))


def _decrypt_manifest(
    encrypted: bytes,
    identity_file: str | os.PathLike[str],
    cancelled: Callable[[], bool] | None,
) -> SnapshotManifest:
    with (
        _sealed_input(encrypted) as source,
        _regular_file(identity_file, "recovery identity") as key,
        ExitStack() as children,
    ):
        pipeline = _Pipeline(children, cancelled)
        child = pipeline.start(
            "age manifest decryption",
            [
                _tool("age"),
                "--decrypt",
                "--identity",
                str(_fd_path(key.fileno())),
                "--",
                "-",
            ],
            stdin=source,
            stdout=subprocess.PIPE,
            pass_fds=(key.fileno(),),
        )
        while True:
            pipeline.check()
            try:
                clear, _ = child.communicate(timeout=_CANCELLATION_INTERVAL)
                break
            except subprocess.TimeoutExpired:
                continue
        pipeline.wait()
        _check_metadata_size(clear, _METADATA_LIMIT, "protected snapshot manifest")
        return SnapshotManifest.from_json(clear.decode("utf-8"))


def _read_metadata(directory: int, name: str, limit: int) -> bytes:
    with _regular_file(name, name, directory_fd=directory) as stream:
        data = stream.read(limit + 1)
    _check_metadata_size(data, limit, name)
    return data


def _check_metadata_size(data: bytes, limit: int, label: str) -> None:
    if not 0 < len(data) <= limit:
        raise ArchiveError(f"The {label} size is outside the permitted range.")


def _integrity(data: bytes) -> ArchiveIntegrity:
    return ArchiveIntegrity(len(data), hashlib.sha256(data).hexdigest())
