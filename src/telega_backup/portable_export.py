"""Optional uncompressed TAR transport for an existing signed snapshot."""

import os
import re
import tarfile
from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager, contextmanager
from functools import partial
from typing import BinaryIO

from .archive import (
    _CHUNK_SIZE,
    ArchiveError,
    _check_cancelled,
    _check_output_path,
    _fd_path,
    _open_directory,
)
from .archive_parts import (
    _child_directory,
    _copy_exact,
    _new_file,
    _part_name,
    _regular_file,
    _safe_error,
    _same_version,
    _sync_file,
    _verify_parts,
)
from .manifests import SnapshotIdentity, TransportArchive, TransportIndex, TransportPart
from .signatures import MAX_SIGNATURE_BYTES
from .snapshot import (
    _INDEX,
    _MANIFEST,
    _METADATA_LIMIT,
    _SIGNATURE,
    _archive_directories,
    _authenticate_index,
    _verified_snapshot_files,
    _verify_encrypted_manifest,
)
from .storage import StorageJob, StorageManager

_BLOCK = tarfile.BLOCKSIZE
_ZERO_BLOCK = bytes(_BLOCK)
_PAX_HEADER = "././@PaxHeader"
_PAX_SIZE = re.compile(rb"([1-9][0-9]{0,2}) size=([1-9][0-9]{0,30})\n")
_USTAR_SIZE_LIMIT = 8**11


def export_snapshot(
    directory: str | os.PathLike[str],
    output: str | os.PathLike[str],
    *,
    trusted_keys: Iterable[str | os.PathLike[str]],
    expected_identity: SnapshotIdentity | None = None,
    cancelled: Callable[[], bool] | None = None,
    storage: StorageManager | None = None,
) -> TransportIndex:
    """Verify and package every signed object without changing its bytes."""
    manager = storage or StorageManager()
    with _verified_snapshot_files(
        directory, trusted_keys, expected_identity, cancelled
    ) as (
        snapshot_fd,
        files,
    ):
        metadata = (
            (_INDEX, files.message),
            (_SIGNATURE, files.signature),
            (_MANIFEST, files.encrypted_manifest),
        )
        with manager.job(
            output, check_location=partial(_check_output_path, snapshot_fd)
        ) as job:
            estimate = 2 * _BLOCK + sum(
                _member_size(name, len(data)) for name, data in metadata
            )
            estimate += sum(
                _member_size(_part_path(archive, part), part.integrity.size_bytes)
                for archive in files.index.archives
                for part in archive.parts
            )
            job.preflight(estimate)
            with _new_file(job.path) as staging:
                for name, data in metadata:
                    _write_metadata(staging, name, data, cancelled, job)
                for archive, archive_fd in _archive_directories(
                    snapshot_fd, files.index.archives
                ):

                    def part_output(
                        part: TransportPart,
                    ) -> AbstractContextManager[BinaryIO]:
                        return _member_output(
                            staging,
                            _part_path(archive, part),
                            part.integrity.size_bytes,
                            job,
                        )

                    _verify_parts(
                        archive_fd,
                        archive,
                        None,
                        cancelled,
                        part_output=part_output,
                        job=job,
                    )
                job.write(staging, _ZERO_BLOCK * 2)
                _sync_file(staging)

            def ready() -> None:
                _check_cancelled(cancelled)
                _check_output_path(snapshot_fd, job.destination_fd, job.staging_fd)

            job.publish(ready)
        return files.index


def import_snapshot(
    source: str | os.PathLike[str],
    output: str | os.PathLike[str],
    *,
    trusted_keys: Iterable[str | os.PathLike[str]],
    expected_identity: SnapshotIdentity | None = None,
    cancelled: Callable[[], bool] | None = None,
    storage: StorageManager | None = None,
) -> TransportIndex:
    """Publish a snapshot directory only after verifying its signed ciphertext."""
    _check_cancelled(cancelled)
    manager = storage or StorageManager()
    try:
        with _regular_file(source, "portable snapshot") as stream:
            original = os.fstat(stream.fileno())
            message = _read_metadata_member(stream, _INDEX, _METADATA_LIMIT, cancelled)
            signature = _read_metadata_member(
                stream, _SIGNATURE, MAX_SIGNATURE_BYTES, cancelled
            )
            index = _authenticate_index(
                message, signature, trusted_keys, expected_identity, cancelled
            )
            encrypted = _read_metadata_member(
                stream, _MANIFEST, _METADATA_LIMIT, cancelled
            )
            _verify_encrypted_manifest(encrypted, index)
            with manager.job(output) as job:
                metadata = (
                    (_INDEX, message),
                    (_SIGNATURE, signature),
                    (_MANIFEST, encrypted),
                )
                job.preflight(
                    sum(len(data) for _, data in metadata)
                    + sum(archive.ciphertext.size_bytes for archive in index.archives)
                )
                job.path.mkdir(mode=0o700)
                with _open_directory(job.path) as root:
                    for name, data in metadata:
                        with _new_file(_fd_path(root) / name) as file:
                            _write_bytes(file, data, cancelled, job)
                            _sync_file(file)
                    _import_parts(stream, root, index, cancelled, job)
                    os.fsync(root)

                def ready() -> None:
                    _check_cancelled(cancelled)
                    if not _same_version(original, os.fstat(stream.fileno())):
                        raise ArchiveError(
                            "The portable snapshot changed during import."
                        )

                job.publish(ready)
    except (OSError, ValueError, tarfile.TarError) as error:
        raise ArchiveError(f"Portable import failed. {_safe_error(error)}") from None
    return index


def _import_parts(
    stream: BinaryIO,
    root: int,
    index: TransportIndex,
    cancelled: Callable[[], bool] | None,
    job: StorageJob,
) -> None:
    pending: dict[str, int] = {}
    for archive in index.archives:
        _check_cancelled(cancelled)
        component = _fd_path(root) / str(archive.component_id)
        component.mkdir(mode=0o700, exist_ok=True)
        with _child_directory(root, component.name) as fd:
            os.mkdir(str(archive.archive_id), mode=0o700, dir_fd=fd)
        for part in archive.parts:
            pending[_part_path(archive, part)] = part.integrity.size_bytes

    while member := _read_header(stream, cancelled):
        size = pending.pop(member.name, None)
        if size is None:
            raise ArchiveError("Unexpected or duplicate member in the portable TAR.")
        if member.size != size:
            raise ArchiveError("A ciphertext part has the wrong TAR member size.")
        # Every path used on disk must exactly match a name derived from signed IDs.
        component_name, archive_name, part_name = member.name.split("/")
        with (
            _child_directory(root, component_name) as component_fd,
            _child_directory(component_fd, archive_name) as archive_fd,
            _new_file(_fd_path(archive_fd) / part_name) as file,
        ):
            _copy_exact(stream, size, file, cancelled, job=job)
            _sync_file(file)
        _read_padding(stream, size)
    if pending:
        raise ArchiveError("The portable TAR is missing required parts.")

    for archive, archive_fd in _archive_directories(root, index.archives):
        _verify_parts(archive_fd, archive, None, cancelled, job=job)
        os.fsync(archive_fd)
    for component_id in {archive.component_id for archive in index.archives}:
        with _child_directory(root, str(component_id)) as fd:
            os.fsync(fd)


def _part_path(archive: TransportArchive, part: TransportPart) -> str:
    return f"{archive.component_id}/{archive.archive_id}/{_part_name(part.part_id)}"


@contextmanager
def _member_output(
    output: BinaryIO, name: str, size: int, job: StorageJob
) -> Iterator[BinaryIO]:
    job.write(output, _encode_header(name, size))
    yield output
    job.write(output, bytes(-size % _BLOCK))


def _write_metadata(
    output: BinaryIO,
    name: str,
    data: bytes,
    cancelled: Callable[[], bool] | None,
    job: StorageJob,
) -> None:
    with _member_output(output, name, len(data), job) as destination:
        _write_bytes(destination, data, cancelled, job)


def _write_bytes(
    stream: BinaryIO, data: bytes, cancelled: Callable[[], bool] | None, job: StorageJob
) -> None:
    for offset in range(0, len(data), job.policy.buffer_size):
        _check_cancelled(cancelled)
        job.write(stream, memoryview(data)[offset : offset + job.policy.buffer_size])


def _member_size(name: str, size: int) -> int:
    return len(_encode_header(name, size)) + size + (-size % _BLOCK)


def _encode_header(name: str, size: int) -> bytes:
    member = tarfile.TarInfo(name)
    member.mode = 0o600
    if size < _USTAR_SIZE_LIMIT:
        member.size = size
        return member.tobuf(format=tarfile.USTAR_FORMAT)

    # A size-only POSIX PAX record carries sizes beyond the USTAR octal field.
    tail = f" size={size}\n".encode("ascii")
    length = len(tail) + 1
    while (actual := len(tail) + len(str(length))) != length:
        length = actual
    extended = tarfile.TarInfo(_PAX_HEADER)
    extended.type = tarfile.XHDTYPE
    extended.size = length
    record = str(length).encode("ascii") + tail
    return (
        extended.tobuf(format=tarfile.USTAR_FORMAT)
        + record
        + bytes(-length % _BLOCK)
        + member.tobuf(format=tarfile.USTAR_FORMAT)
    )


def _read_metadata_member(
    stream: BinaryIO,
    name: str,
    limit: int,
    cancelled: Callable[[], bool] | None,
) -> bytes:
    member = _read_header(stream, cancelled)
    if member is None or member.name != name or not 0 < member.size <= limit:
        raise ArchiveError(
            f"The portable TAR must begin with its bounded {name} member in order."
        )
    data = stream.read(member.size)
    if len(data) != member.size:
        raise ArchiveError("A portable TAR metadata member is truncated.")
    _read_padding(stream, member.size)
    _check_cancelled(cancelled)
    return data


def _read_header(
    stream: BinaryIO,
    cancelled: Callable[[], bool] | None,
) -> tarfile.TarInfo | None:
    _check_cancelled(cancelled)
    header = stream.read(_BLOCK)
    if header == _ZERO_BLOCK:
        if stream.read(_BLOCK) != _ZERO_BLOCK:
            raise ArchiveError("The portable TAR end marker is incomplete.")
        while trailing := stream.read(_CHUNK_SIZE):
            _check_cancelled(cancelled)
            if len(trailing) % _BLOCK or trailing.strip(b"\0"):
                raise ArchiveError(
                    "Unexpected bytes follow the portable TAR end marker."
                )
        return None

    member = _decode_header(header)
    if member.type == tarfile.XHDTYPE:
        if member.name != _PAX_HEADER or not 0 < member.size <= 128:
            raise ArchiveError("Unsupported PAX metadata in the portable TAR.")
        record = stream.read(member.size)
        match = _PAX_SIZE.fullmatch(record)
        if len(record) != member.size or match is None or int(match[1]) != len(record):
            raise ArchiveError(
                "The portable TAR accepts only a bounded PAX size record."
            )
        _read_padding(stream, member.size)
        member = _decode_header(stream.read(_BLOCK))
        member.size = int(match[2])
    if member.type != tarfile.REGTYPE or member.linkname or member.size < 0:
        raise ArchiveError("Only regular file members are allowed in the portable TAR.")
    return member


def _decode_header(header: bytes) -> tarfile.TarInfo:
    try:
        return tarfile.TarInfo.frombuf(header, "ascii", "strict")
    except (tarfile.HeaderError, UnicodeError):
        raise ArchiveError("Invalid or truncated portable TAR header.") from None


def _read_padding(stream: BinaryIO, size: int) -> None:
    count = -size % _BLOCK
    if stream.read(count) != bytes(count):
        raise ArchiveError("Invalid or truncated portable TAR padding.")
