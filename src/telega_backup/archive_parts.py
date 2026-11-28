"""Stream ciphertext into opaque parts and verify it against a transport record."""

import ctypes
import errno
import hashlib
import os
import shutil
import stat
import tempfile
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from pathlib import Path
from typing import BinaryIO
from uuid import uuid4

from .archive import (
    _CHUNK_SIZE,
    _DIRECTORY_FLAGS,
    ArchiveError,
    _check_cancelled,
    _check_new_output,
    _check_output_path,
    _fd_path,
    _open_directory,
)
from .manifests import (
    ArchiveId,
    ArchiveIntegrity,
    ComponentId,
    PartId,
    TransportArchive,
    TransportPart,
)

DEFAULT_PART_SIZE = 1_900_000_000


def split_archive(
    source: str | os.PathLike[str],
    output: str | os.PathLike[str],
    *,
    component_id: ComponentId,
    archive_id: ArchiveId,
    part_size: int | None = DEFAULT_PART_SIZE,
    expected: ArchiveIntegrity | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> TransportArchive:
    """Publish the parts as a new directory and leave the input archive in place."""
    if part_size is not None and (type(part_size) is not int or part_size < 1):
        raise ArchiveError("The maximum part size must be a positive byte count.")
    try:
        with (
            _regular_file(source, "encrypted archive") as stream,
            _staged_directory(Path(output), cancelled) as staged,
        ):
            original = os.fstat(stream.fileno())
            total = original.st_size
            if total == 0:
                raise ArchiveError("The encrypted archive is empty.")
            if expected is not None and total != expected.size_bytes:
                raise ArchiveError(
                    "Encrypted archive size differs from the capture record."
                )
            remaining = total
            archive_digest = hashlib.sha256()
            parts: list[TransportPart] = []
            while remaining:
                _check_cancelled(cancelled)
                identifier = PartId(uuid4())
                size = min(remaining, part_size or total)
                part_digest = hashlib.sha256()
                with _new_file(staged / _part_name(identifier)) as part:
                    _copy_exact(
                        stream,
                        size,
                        part,
                        cancelled,
                        part_digest.update,
                        archive_digest.update,
                    )
                    _sync_file(part)
                parts.append(
                    TransportPart(
                        identifier,
                        len(parts) + 1,
                        ArchiveIntegrity(size, part_digest.hexdigest()),
                    )
                )
                remaining -= size
            if stream.read(1) or not _same_version(original, os.fstat(stream.fileno())):
                raise ArchiveError("The encrypted archive changed during splitting.")
            try:
                current = os.stat(source, follow_symlinks=False)
            except FileNotFoundError:
                raise ArchiveError(
                    "The encrypted archive changed during splitting."
                ) from None
            if not _same_version(original, current):
                raise ArchiveError("The encrypted archive changed during splitting.")
            integrity = ArchiveIntegrity(total, archive_digest.hexdigest())
            if expected is not None and integrity != expected:
                raise ArchiveError(
                    "Encrypted archive digest differs from the capture record."
                )
            result = TransportArchive(component_id, archive_id, integrity, tuple(parts))
    except (OSError, ValueError) as error:
        raise ArchiveError(f"Splitting failed. {_safe_error(error)}") from None
    return result


def _verify_parts(
    archive_fd: int,
    archive: TransportArchive,
    destination: BinaryIO | None,
    cancelled: Callable[[], bool] | None,
    *,
    part_output: Callable[[TransportPart], AbstractContextManager[BinaryIO]]
    | None = None,
) -> ArchiveIntegrity:
    """Use the order from a record already verified by the snapshot reader."""
    original = os.fstat(archive_fd)
    expected_names = {_part_name(part.part_id) for part in archive.parts}
    _check_entries(archive_fd, expected_names, "archive parts")
    seen: set[tuple[int, int]] = set()
    archive_digest = hashlib.sha256()
    for part in archive.parts:
        _check_cancelled(cancelled)
        filename = _part_name(part.part_id)
        with _regular_file(filename, "archive part", directory_fd=archive_fd) as stream:
            before = os.fstat(stream.fileno())
            file_identity = before.st_dev, before.st_ino
            if file_identity in seen:
                raise ArchiveError("Duplicate archive part file.")
            seen.add(file_identity)
            if before.st_size != part.integrity.size_bytes:
                raise ArchiveError(f"Part {part.index} has the wrong size.")
            digest = hashlib.sha256()
            with (
                part_output(part) if part_output else nullcontext(destination) as output
            ):
                _copy_exact(
                    stream,
                    before.st_size,
                    output,
                    cancelled,
                    digest.update,
                    archive_digest.update,
                )
            if stream.read(1) or not _same_version(before, os.fstat(stream.fileno())):
                raise ArchiveError(f"Part {part.index} changed during verification.")
            if digest.hexdigest() != part.integrity.sha256:
                raise ArchiveError(f"Part {part.index} failed SHA-256 verification.")
    if not _same_version(original, os.fstat(archive_fd)):
        raise ArchiveError("The archive part directory changed during verification.")
    if archive_digest.hexdigest() != archive.ciphertext.sha256:
        raise ArchiveError("The assembled archive failed SHA-256 verification.")
    return archive.ciphertext


def _part_name(part_id: PartId) -> str:
    return f"{part_id}.part"


def _copy_exact(
    source: BinaryIO,
    remaining: int,
    destination: BinaryIO | None,
    cancelled: Callable[[], bool] | None,
    *update_digests: Callable[[bytes], None],
) -> None:
    while remaining:
        _check_cancelled(cancelled)
        chunk = source.read(min(_CHUNK_SIZE, remaining))
        if not chunk:
            raise ArchiveError("Archive data ended before the expected byte count.")
        for update in update_digests:
            update(chunk)
        if destination is not None:
            destination.write(chunk)
        remaining -= len(chunk)


def _same_version(before: os.stat_result, after: os.stat_result) -> bool:
    return os.path.samestat(before, after) and (
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    ) == (after.st_size, after.st_mtime_ns, after.st_ctime_ns)


def _check_entries(directory_fd: int, names: set[str], label: str) -> None:
    missing = names.copy()
    with os.scandir(directory_fd) as entries:
        for entry in entries:
            if entry.name not in missing:
                raise ArchiveError(f"Unexpected entries in {label}.")
            missing.remove(entry.name)
    if missing:
        raise ArchiveError(f"Missing entries in {label}.")


@contextmanager
def _regular_file(
    path: str | os.PathLike[str], label: str, *, directory_fd: int | None = None
) -> Iterator[BinaryIO]:
    try:
        fd = os.open(
            path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory_fd
        )
    except (OSError, ValueError):
        raise ArchiveError(f"Unable to open the {label} as a regular file.") from None
    with os.fdopen(fd, "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise ArchiveError(f"The {label} must be a regular file.")
        yield file


@contextmanager
def _child_directory(parent: int, name: str) -> Iterator[int]:
    fd = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _new_file(path: Path) -> BinaryIO:
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")


def _sync_file(file: BinaryIO) -> None:
    file.flush()
    os.fsync(file.fileno())


@contextmanager
def _staged_directory(
    output: Path,
    cancelled: Callable[[], bool] | None,
    *,
    source_fd: int | None = None,
) -> Iterator[Path]:
    _check_cancelled(cancelled)
    with _open_directory(output.parent.resolve(strict=True)) as output_fd:
        if source_fd is not None:
            _check_output_path(source_fd, output_fd)
        _check_new_output(output_fd, output.name)
        staged = Path(
            tempfile.mkdtemp(prefix=".telega-backup-", dir=_fd_path(output_fd))
        )
        published = False
        try:
            yield staged
            with _open_directory(staged) as stage_fd:
                os.fsync(stage_fd)
            if source_fd is not None:
                _check_output_path(source_fd, output_fd)
            _check_cancelled(cancelled)
            _rename_new_directory(output_fd, staged.name, output.name)
            published = True
        finally:
            if not published:
                shutil.rmtree(staged)


def _rename_new_directory(parent: int, old: str, new: str) -> None:
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        raise ArchiveError(
            "Atomic directory publication requires Linux renameat2."
        ) from None
    renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    renameat2.restype = ctypes.c_int
    rename_noreplace = 1
    if (
        renameat2(parent, os.fsencode(old), parent, os.fsencode(new), rename_noreplace)
        != 0
    ):
        status = ctypes.get_errno()
        if status == errno.EEXIST:
            raise ArchiveError("The archive output already exists.")
        raise OSError(status, os.strerror(status))


def _safe_error(error: Exception) -> str:
    if isinstance(error, OSError):
        return error.strerror or "Filesystem failure."
    return "Invalid metadata or path."
