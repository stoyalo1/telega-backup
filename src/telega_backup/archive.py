"""Experimental GNU TAR capture for disposable local Linux fixtures."""

import fnmatch
import hashlib
import os
import selectors
import shutil
import stat
import subprocess  # nosec B404
import tarfile
import tempfile
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO, cast

from .manifests import ArchiveIntegrity

_CHUNK_SIZE = 1024 * 1024
_CANCELLATION_INTERVAL = 0.2
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class ArchiveError(RuntimeError):
    """An archive or snapshot operation could not be completed."""


@dataclass(frozen=True)
class _TarCapture:
    command: list[str]
    source_fd: int
    output_fd: int
    staging: BinaryIO
    expected_members: int


def create_tar_archive(
    source: str | os.PathLike[str],
    output: str | os.PathLike[str],
    *,
    exclusions: Iterable[str] = (),
    cancelled: Callable[[], bool] | None = None,
) -> ArchiveIntegrity:
    """Capture one directory and publish a private archive only after success."""
    with _prepare_tar_capture(source, output, exclusions, cancelled) as capture:
        integrity = _write_tar(
            capture.command,
            capture.source_fd,
            capture.output_fd,
            capture.staging,
            cancelled,
        )
        capture.staging.flush()
        _check_tar_members(capture.staging, capture.expected_members, cancelled)
    return integrity


@contextmanager
def _prepare_tar_capture(
    source: str | os.PathLike[str],
    output: str | os.PathLike[str],
    exclusions: Iterable[str],
    cancelled: Callable[[], bool] | None,
) -> Iterator[_TarCapture]:
    _check_cancelled(cancelled)
    tar = shutil.which("tar")
    if tar is None:
        raise ArchiveError("GNU TAR is required to create an archive.")

    if isinstance(exclusions, str):
        exclusions = (exclusions,)
    patterns = tuple(_exclusion(pattern) for pattern in exclusions)
    try:
        output_path = Path(output)
        output_parent = output_path.parent.resolve(strict=True)
        with (
            _open_directory(Path(source), preserve_atime=True) as source_fd,
            _open_directory(output_parent) as output_fd,
        ):
            _check_output_path(source_fd, output_fd)
            _check_new_output(output_fd, output_path.name)
            members = _check_tree(
                source_fd, "", patterns, os.fstat(output_fd), cancelled
            )
            with _staged_output(
                output_fd, output_path.name, cancelled, source_fd=source_fd
            ) as (
                staging,
                staging_name,
            ):
                yield _TarCapture(
                    _tar_command(os.path.abspath(tar), patterns, staging_name),
                    source_fd,
                    output_fd,
                    staging,
                    members,
                )
    except (OSError, ValueError, RecursionError, tarfile.TarError) as error:
        raise ArchiveError(f"Archive creation failed. {error}") from error


def _exclusion(pattern: str) -> str:
    pattern = pattern.removeprefix("./").rstrip("/")
    if any(part in ("", ".", "..") for part in pattern.split("/")) or any(
        character in pattern for character in "[]\\\0"
    ):
        raise ArchiveError("Exclusions must be relative paths or * and ? patterns.")
    return pattern


@contextmanager
def _open_directory(
    path: Path | str, *, parent_fd: int | None = None, preserve_atime: bool = False
) -> Iterator[int]:
    flags = _DIRECTORY_FLAGS | (os.O_NOATIME if preserve_atime else 0)
    fd = os.open(path, flags, dir_fd=parent_fd)
    try:
        yield fd
    finally:
        os.close(fd)


def _fd_path(fd: int) -> Path:
    return Path("/proc/self/fd") / str(fd)


def _check_output_path(source_fd: int, output_fd: int) -> None:
    source_path = Path(os.readlink(_fd_path(source_fd)))
    output_path = Path(os.readlink(_fd_path(output_fd)))
    if output_path.is_relative_to(source_path):
        raise ArchiveError("The output directory must be outside the source tree.")


def _check_cancelled(cancelled: Callable[[], bool] | None) -> None:
    if cancelled is not None and cancelled():
        raise ArchiveError("Archive creation interrupted.")


def _check_tree(
    directory_fd: int,
    prefix: str,
    patterns: tuple[str, ...],
    output_stat: os.stat_result,
    cancelled: Callable[[], bool] | None,
) -> int:
    if os.path.samestat(os.fstat(directory_fd), output_stat):
        raise ArchiveError("The output directory must be outside the source tree.")
    count = 1
    with os.scandir(directory_fd) as entries:
        for entry in entries:
            _check_cancelled(cancelled)
            relative = prefix + entry.name
            if any(fnmatch.fnmatchcase(relative, pattern) for pattern in patterns):
                continue
            mode = entry.stat(follow_symlinks=False).st_mode
            if stat.S_ISDIR(mode):
                with _open_directory(
                    entry.name, parent_fd=directory_fd, preserve_atime=True
                ) as child_fd:
                    count += _check_tree(
                        child_fd, relative + "/", patterns, output_stat, cancelled
                    )
            elif stat.S_ISREG(mode) or stat.S_ISLNK(mode):
                count += 1
            else:
                raise ArchiveError(f"Unsupported source file type at {relative!r}.")
    return count


def _check_new_output(output_fd: int, output_name: str) -> None:
    if os.path.lexists(_fd_path(output_fd) / output_name):
        raise ArchiveError("The archive output already exists.")


@contextmanager
def _staged_output(
    output_fd: int,
    output_name: str,
    cancelled: Callable[[], bool] | None,
    *,
    source_fd: int | None = None,
) -> Iterator[tuple[BinaryIO, str]]:
    _check_cancelled(cancelled)
    _check_new_output(output_fd, output_name)
    staging_fd, staging_path = tempfile.mkstemp(
        prefix=".telega-backup-", suffix=".tmp", dir=_fd_path(output_fd)
    )
    staging_name = Path(staging_path).name
    try:
        with os.fdopen(staging_fd, "w+b") as staging:
            yield staging, staging_name
            staging.flush()
            os.fsync(staging.fileno())
            if source_fd is not None:
                _check_output_path(source_fd, output_fd)
            _check_cancelled(cancelled)
            try:
                os.link(
                    staging_name,
                    output_name,
                    src_dir_fd=output_fd,
                    dst_dir_fd=output_fd,
                    follow_symlinks=False,
                )
            except FileExistsError as error:
                raise ArchiveError("The archive output already exists.") from error
    finally:
        os.unlink(staging_name, dir_fd=output_fd)


def _tar_command(tar: str, patterns: tuple[str, ...], staging_name: str) -> list[str]:
    return [
        tar,
        "--create",
        "--file=-",
        "--format=pax",
        "--numeric-owner",
        "--acls",
        "--xattrs",
        "--sparse",
        "--atime-preserve=system",
        "--anchored",
        "--wildcards",
        "--wildcards-match-slash",
        *(f"--exclude=./{pattern}" for pattern in patterns),
        # Keep staging out of the stream even if the output directory is moved.
        "--no-anchored",
        "--no-wildcards",
        f"--exclude={staging_name}",
        "--",
        ".",
    ]


def _write_tar(
    command: list[str],
    source_fd: int,
    output_fd: int,
    staging: BinaryIO,
    cancelled: Callable[[], bool] | None,
) -> ArchiveIntegrity:
    digest = hashlib.sha256()
    size = 0
    with tempfile.TemporaryFile(dir=_fd_path(output_fd)) as diagnostics:
        # Invoke GNU TAR directly and keep TAR_OPTIONS from changing capture semantics.
        with subprocess.Popen(  # nosec B603
            command,
            cwd=_fd_path(source_fd),
            pass_fds=(source_fd,),
            env={"LC_ALL": "C.UTF-8"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=diagnostics,
        ) as process:
            try:
                # PIPE supplies a binary stream.
                stdout = cast(BinaryIO, process.stdout)
                with selectors.DefaultSelector() as readable:
                    readable.register(stdout, selectors.EVENT_READ)
                    while True:
                        _check_cancelled(cancelled)
                        if not readable.select(_CANCELLATION_INTERVAL):
                            continue
                        chunk = os.read(stdout.fileno(), _CHUNK_SIZE)
                        if not chunk:
                            break
                        staging.write(chunk)
                        digest.update(chunk)
                        size += len(chunk)
                status = _wait_for_tar(process, cancelled)
            except BaseException:
                process.kill()
                raise

        diagnostics.seek(0)
        detail = diagnostics.read(4096).decode("utf-8", errors="replace").strip()
        if status or detail or not size:
            raise ArchiveError(
                f"GNU TAR did not complete the capture (status {status}). {detail}"
            )
    return ArchiveIntegrity(size, digest.hexdigest())


def _wait_for_tar(
    process: subprocess.Popen[bytes], cancelled: Callable[[], bool] | None
) -> int:
    while True:
        _check_cancelled(cancelled)
        try:
            return process.wait(timeout=_CANCELLATION_INTERVAL)
        except subprocess.TimeoutExpired:
            continue


def _check_tar_members(
    staging: BinaryIO, expected_members: int, cancelled: Callable[[], bool] | None
) -> None:
    """Check the headers and compare the member count with the source walk."""
    staging.seek(0)
    with tarfile.open(fileobj=staging, mode="r:") as archive:
        count = _validate_member_headers(archive, cancelled)
        staging.seek(archive.offset)
        end_marker = bytes(2 * tarfile.BLOCKSIZE)
        if staging.read(len(end_marker)) != end_marker:
            raise ArchiveError("The TAR end marker is missing or incomplete.")
        _validate_member_count(count, expected_members)


def _validate_member_headers(
    archive: tarfile.TarFile, cancelled: Callable[[], bool] | None
) -> int:
    root = archive.next()
    if root is None or root.name != "." or not root.isdir():
        raise ArchiveError("The archive is missing its relative source root.")
    count = 1
    while member := archive.next():
        _check_cancelled(cancelled)
        count += 1
        if not (member.isfile() or member.isdir() or member.issym() or member.islnk()):
            raise ArchiveError(f"Unsupported archive file type at {member.name!r}.")
        if not _relative(member.name) or (
            member.islnk() and not _relative(member.linkname)
        ):
            raise ArchiveError("Archive member paths must be relative to the source.")
        # TarFile retains previously read headers unless explicitly released.
        archive.members.clear()  # type: ignore[attr-defined]
    return count


def _validate_member_count(count: int, expected_members: int) -> None:
    if count != expected_members:
        raise ArchiveError(
            f"TAR member count {count} differs from the source count {expected_members}."
        )


def _relative(name: str) -> bool:
    path = PurePosixPath(name)
    return bool(name) and not path.is_absolute() and ".." not in path.parts
