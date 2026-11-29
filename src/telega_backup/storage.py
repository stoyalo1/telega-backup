"""Space policy and owner-identified, advisory-locked staging on Linux."""

from __future__ import annotations

import ctypes
import errno
import fcntl
import os
import stat
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import BinaryIO
from uuid import UUID, uuid4

from .errors import (
    ArchiveError,
    OutputExists,
    PublicationUncertain,
    StorageLimitExceeded,
)

DEFAULT_BUFFER_SIZE = 1024 * 1024
DEFAULT_MINIMUM_FREE = 5 * 1024**3
_ROOT = ".telega-staging"
_OWNER = ".owner"
_JOB = ".job"
_PAYLOAD = "payload"
_METADATA = {"snapshot.json.age", "transport.json", "transport.json.minisig"}
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class StagingLayout(StrEnum):
    SNAPSHOT = "snapshot"
    RECOVERY = "recovery"
    ROLLING = "rolling"
    EXTRACTION = "extraction"


MAX_EXTRACTION_DEPTH = 64


@dataclass(frozen=True)
class StoragePolicy:
    staging_directory: Path | None = None
    minimum_free_bytes: int | None = None
    maximum_staging_bytes: int | None = None
    maximum_jobs: int = 1
    compression_level: int = 3
    compression_threads: int = 2
    buffer_size: int = DEFAULT_BUFFER_SIZE

    def __post_init__(self) -> None:
        for value in (self.minimum_free_bytes, self.maximum_staging_bytes):
            if value is not None and (type(value) is not int or value < 0):
                raise ArchiveError("Storage limits must be nonnegative byte counts.")
        for value in (self.maximum_jobs, self.compression_threads, self.buffer_size):
            if type(value) is not int or value < 1:
                raise ArchiveError(
                    "Job count, compression threads and buffer size must be positive integers."
                )
        if (
            type(self.compression_level) is not int
            or not 1 <= self.compression_level <= 19
        ):
            raise ArchiveError("Zstandard compression level must be in the range 1–19.")


@dataclass
class StagingReport:
    available_bytes: int
    reserve_bytes: int
    active_jobs: int = 0
    abandoned_jobs: int = 0
    removed_jobs: int = 0
    unknown_entries: int = 0
    refused_jobs: int = 0


def _capacity(fd: int, minimum: int | None) -> tuple[int, int]:
    return _capacity_from(os.fstatvfs(fd), minimum)


def _capacity_from(space: os.statvfs_result, minimum: int | None) -> tuple[int, int]:
    unit = space.f_frsize or space.f_bsize
    capacity = space.f_blocks * unit
    reserve = (
        max(DEFAULT_MINIMUM_FREE, (capacity + 19) // 20) if minimum is None else minimum
    )
    return space.f_bavail * unit, reserve


def check_space(fd: int, incoming: int = 0, *, minimum: int | None = None) -> None:
    space = os.fstatvfs(fd)
    available, reserve = _capacity_from(space, minimum)
    unit = space.f_frsize or space.f_bsize
    allocation = (incoming + unit - 1) // unit * unit
    if available - reserve < allocation:
        raise StorageLimitExceeded(
            f"Insufficient space above the configured reserve (available {available}, reserve {reserve}, requested {incoming} bytes)."
        )


class StorageManager:
    """Manage cooperating jobs rooted on the destination filesystem."""

    def __init__(self, policy: StoragePolicy | None = None) -> None:
        self.policy = policy or StoragePolicy()

    @contextmanager
    def job(
        self,
        output: str | os.PathLike[str],
        *,
        check_location: Callable[[int, int, int | None], None] | None = None,
        layout: StagingLayout = StagingLayout.SNAPSHOT,
    ) -> Iterator[StorageJob]:
        destination = Path(output)
        try:
            with ExitStack() as opened:
                parent = opened.enter_context(_directory(destination.parent))
                base = opened.enter_context(
                    _directory(self.policy.staging_directory or destination.parent)
                )
                _require_outside_staging(parent, base)
                if _mount_id(parent) != _mount_id(base):
                    raise ArchiveError(
                        "Staging and publication must use the same mounted filesystem."
                    )
                _expect_new(parent, destination.name)
                check_space(parent, minimum=self.policy.minimum_free_bytes)
                root = opened.enter_context(self._root(base, create=False))
                if check_location is not None:
                    check_location(parent, base, root)
                if root is None:
                    root = opened.enter_context(self._root(base, create=True))
                if root is None:
                    raise ArchiveError(
                        "The staging root disappeared before job creation."
                    )
                with _lock(root):
                    if (
                        self._inspect(root, diagnose=False).active_jobs
                        >= self.policy.maximum_jobs
                    ):
                        raise StorageLimitExceeded(
                            "The staging job limit has been reached."
                        )
                    name = f"job-{uuid4()}"
                    with _initialize_directory(root, name, _JOB, layout) as initial:
                        fcntl.flock(initial, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        job_fd = os.dup(initial)
                        opened.callback(os.close, job_fd)
                job = StorageJob(
                    self.policy, root, job_fd, parent, destination, name, layout
                )
                failure = None
                try:
                    job.preflight()
                    yield job
                except BaseException as error:
                    failure = error
                    raise
                finally:
                    if layout is not StagingLayout.ROLLING or job._published:
                        try:
                            with _lock(root):
                                _delete_job(root, job_fd, name)
                        except (OSError, ArchiveError):
                            if failure is None:
                                raise
                            failure.add_note(
                                "The staging job was preserved for safe inspection."
                            )
        except OSError as error:
            detail = error.strerror or "Filesystem failure"
            failure_type = (
                StorageLimitExceeded
                if error.errno in (errno.ENOSPC, errno.EDQUOT)
                else ArchiveError
            )
            raise failure_type(f"Staging operation failed. {detail}.") from None

    def inspect(
        self, destination_parent: Path, *, cleanup: bool = False
    ) -> StagingReport:
        """Return path-free diagnostics and optionally remove unlocked owned jobs."""
        try:
            with (
                _directory(destination_parent) as parent,
                _directory(self.policy.staging_directory or destination_parent) as base,
                self._root(base, create=False) as root,
            ):
                _require_outside_staging(parent, base)
                if _mount_id(parent) != _mount_id(base):
                    raise ArchiveError(
                        "Staging and publication must use the same mounted filesystem."
                    )
                if root is None:
                    return StagingReport(
                        *_capacity(parent, self.policy.minimum_free_bytes)
                    )
                with _lock(root):
                    return self._inspect(root, cleanup=cleanup)
        except OSError as error:
            raise ArchiveError(
                f"Unable to inspect staging. {error.strerror or 'Filesystem failure'}."
            ) from None

    @contextmanager
    def _root(self, base: int, *, create: bool) -> Iterator[int | None]:
        with ExitStack() as opened:
            with _lock(base):
                try:
                    root = opened.enter_context(_directory(_ROOT, base))
                except FileNotFoundError:
                    root = None
                    if create:
                        with _initialize_directory(base, _ROOT, _OWNER):
                            pass
                        root = opened.enter_context(_directory(_ROOT, base))
                if root is not None:
                    if not _private_directory(root) or not _has_marker(
                        root, _OWNER, _marker(root, root)
                    ):
                        raise ArchiveError(
                            "The staging directory is unrecognized or lacks owner-only permissions."
                        )
                    if _mount_id(root) != _mount_id(base):
                        raise ArchiveError(
                            "The staging root crosses an unexpected mount boundary."
                        )
            yield root

    def _inspect(
        self, root: int, *, cleanup: bool = False, diagnose: bool = True
    ) -> StagingReport:
        report = StagingReport(*_capacity(root, self.policy.minimum_free_bytes))
        for name in os.listdir(root):
            if name == _OWNER:
                continue
            try:
                with _owned_job(root, name) as (job, layout):
                    try:
                        fcntl.flock(job, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        report.active_jobs += 1
                        continue
                    report.abandoned_jobs += 1
                    if cleanup and layout is StagingLayout.ROLLING:
                        report.refused_jobs += 1
                    elif cleanup:
                        try:
                            _delete_job(root, job, name)
                        except (OSError, ArchiveError):
                            report.refused_jobs += 1
                        else:
                            report.removed_jobs += 1
                    elif diagnose:
                        try:
                            _walk(job, _mount_id(root), 0, layout)
                        except (OSError, ArchiveError):
                            report.refused_jobs += 1
            except (OSError, ArchiveError):
                report.unknown_entries += 1
        return report


class StorageJob:
    def __init__(
        self,
        policy: StoragePolicy,
        root: int,
        directory: int,
        parent: int,
        output: Path,
        name: str,
        layout: StagingLayout,
    ) -> None:
        self.policy = policy
        self._root = root
        self._directory = directory
        self._parent = parent
        self._output = output
        self._layout = layout
        self._published = False
        self.path = _fd_path(directory) / _PAYLOAD
        self.staging_name = name
        self.staging_fd = root
        self.destination_fd = parent

    def preflight(self, incoming: int = 0) -> None:
        with _lock(self._root):
            self._check(incoming)

    def sync_staging(self) -> None:
        os.fsync(self._directory)

    def _check(self, incoming: int) -> None:
        check_space(self._directory, incoming, minimum=self.policy.minimum_free_bytes)
        remaining = self._remaining_staging_bytes()
        if remaining is not None and remaining < incoming:
            raise StorageLimitExceeded(
                f"The maximum staging usage would be exceeded (remaining {remaining}, requested {incoming} bytes)."
            )

    def _remaining_staging_bytes(self) -> int | None:
        """Measure managed headroom while the caller holds the registry lock."""
        limit = self.policy.maximum_staging_bytes
        if limit is None:
            return None
        used = _allocated(os.fstat(self._root)) + _allocated(
            os.stat(_OWNER, dir_fd=self._root, follow_symlinks=False)
        )
        used += sum(
            _job_usage(self._root, name)
            for name in os.listdir(self._root)
            if name != _OWNER
        )
        return limit - used

    def write(self, stream: BinaryIO, data: bytes | memoryview) -> None:
        if not data:
            return
        if self.policy.maximum_staging_bytes is None:
            self._check(len(data))
            _write_all(stream, data)
        else:
            with _lock(self._root):
                self._check(len(data))
                _write_all(stream, data)
                stream.flush()
                self._check(0)

    def publish(self, check_ready: Callable[[], None] | None = None) -> None:
        """Install an already synchronized payload and require parent synchronization."""
        _walk(self._directory, _mount_id(self._root), 0, self._layout)
        os.fsync(self._directory)
        with _lock(self._root):
            self._check(0)
            check_space(self._parent, minimum=self.policy.minimum_free_bytes)
            if check_ready is not None:
                check_ready()
            with _directory(self._output.parent) as current:
                _require_outside_staging(current)
                if not os.path.samestat(os.fstat(self._parent), os.fstat(current)):
                    raise ArchiveError(
                        "The destination directory changed before publication."
                    )
            rename_noreplace(self._directory, _PAYLOAD, self._parent, self._output.name)
        sync_published(self._parent, self._directory)
        self._published = True


def sync_published(parent: int, source_parent: int | None = None) -> None:
    try:
        os.fsync(parent)
        if source_parent is not None:
            os.fsync(source_parent)
    except OSError:
        raise PublicationUncertain(
            "The output was published and preserved, but directory synchronization failed. Durability is uncertain."
        ) from None


def rename_noreplace(source: int, old: str, destination: int, new: str) -> None:
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        raise ArchiveError("Atomic publication requires Linux renameat2.") from None
    rename.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    rename.restype = ctypes.c_int
    if rename(source, os.fsencode(old), destination, os.fsencode(new), 1) != 0:
        status = ctypes.get_errno()
        if status == errno.EEXIST:
            raise OutputExists("The archive output already exists.")
        raise OSError(status, os.strerror(status))


def _write_all(stream: BinaryIO, data: bytes | memoryview) -> None:
    if stream.write(data) != len(data):
        raise StorageLimitExceeded(
            "The staging write was incomplete. Check available storage and quotas."
        )


def _fd_path(fd: int) -> Path:
    return Path("/proc/self/fd") / str(fd)


def _require_outside_staging(*directories: int) -> None:
    if any(_ROOT in Path(os.readlink(_fd_path(fd))).parts for fd in directories):
        raise ArchiveError(
            "Staging bases and destinations must be outside managed staging trees."
        )


@contextmanager
def _directory(name: str | Path, parent: int | None = None) -> Iterator[int]:
    with ExitStack() as opened:
        if parent is None:
            path = Path(name)
            parent = os.open(path.anchor or ".", _DIR_FLAGS)
            opened.callback(os.close, parent)
            parts = path.parts[1:] if path.anchor else path.parts
        else:
            parts = (os.fspath(name),)
        for part in parts:
            parent = os.open(part, _DIR_FLAGS, dir_fd=parent)
            opened.callback(os.close, parent)
        yield parent


@contextmanager
def _initialize_directory(
    parent: int, name: str, marker: str, layout: StagingLayout = StagingLayout.SNAPSHOT
) -> Iterator[int]:
    os.mkdir(name, 0o700, dir_fd=parent)
    with _directory(name, parent) as fd:
        try:
            os.fchmod(fd, 0o700)
            _store_marker(
                fd, marker, _marker(fd if marker == _OWNER else parent, fd, layout)
            )
            os.fsync(parent)
            yield fd
        except BaseException as error:
            try:
                if os.path.samestat(
                    os.fstat(fd), os.stat(name, dir_fd=parent, follow_symlinks=False)
                ):
                    if marker in os.listdir(fd):
                        os.unlink(marker, dir_fd=fd)
                    os.rmdir(name, dir_fd=parent)
            except OSError:
                error.add_note(
                    "The staging marker could not be initialized or removed safely."
                )
            raise


@contextmanager
def _lock(fd: int) -> Iterator[None]:
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)


def _private_directory(fd: int) -> bool:
    info = os.fstat(fd)
    return info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700


def _expect_new(fd: int, name: str) -> None:
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise OutputExists("The archive output already exists.")


def _mount_id(fd: int) -> int:
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        for line in info:
            if line.startswith("mnt_id:"):
                return int(line.split()[1])
    raise ArchiveError("The staging mount could not be identified.")


def _marker(
    root: int, entry: int, layout: StagingLayout = StagingLayout.SNAPSHOT
) -> bytes:
    parent, job = os.fstat(root), os.fstat(entry)
    marker = f"telega-backup staging v1\n{parent.st_dev}:{parent.st_ino}:{job.st_dev}:{job.st_ino}\n"
    if layout is not StagingLayout.SNAPSHOT:
        marker += f"{layout.value}\n"
    return marker.encode()


def _store_marker(fd: int, name: str, marker: bytes) -> None:
    options = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(name, options, 0o600, dir_fd=fd), "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        _write_all(stream, marker)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(fd)


def _has_marker(
    fd: int, name: str, expected: bytes, *, owner: int | None = None
) -> bool:
    try:
        with os.fdopen(
            os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb"
        ) as stream:
            state = os.fstat(stream.fileno())
            return (
                stat.S_ISREG(state.st_mode)
                and state.st_uid == (os.geteuid() if owner is None else owner)
                and state.st_nlink == 1
                and stat.S_IMODE(state.st_mode) == 0o600
                and _mount_id(fd) == _mount_id(stream.fileno())
                and stream.read(len(expected) + 1) == expected
            )
    except OSError:
        return False


def _is_id(value: str) -> bool:
    try:
        parsed = UUID(value)
    except ValueError:
        return False
    return parsed.version == 4 and str(parsed) == value


@contextmanager
def _owned_job(root: int, name: str) -> Iterator[tuple[int, StagingLayout]]:
    if not name.startswith("job-") or not _is_id(name[4:]):
        raise ArchiveError("Unknown staging entry.")
    with _directory(name, root) as job:
        if not _private_directory(job) or _mount_id(root) != _mount_id(job):
            raise ArchiveError("Unknown staging job.")
        yield job, _job_layout(root, job)


def _job_layout(root: int, job: int, *, owner: int | None = None) -> StagingLayout:
    for layout in StagingLayout:
        if _has_marker(job, _JOB, _marker(root, job, layout), owner=owner):
            return layout
    raise ArchiveError("The staging job ownership marker changed or is unknown.")


def _valid_child(name: str, directory: bool, depth: int, layout: StagingLayout) -> bool:
    if layout is StagingLayout.EXTRACTION:
        if depth == 0:
            return name == _PAYLOAD if directory else name == _JOB
        if depth <= 2:
            return directory and _is_id(name)
        return depth < 3 + MAX_EXTRACTION_DEPTH
    if layout is StagingLayout.RECOVERY:
        match depth:
            case 0:
                return (directory and name == _PAYLOAD) or (
                    not directory and name == _JOB
                )
            case 1:
                return directory and _is_id(name)
            case 2:
                return not directory and name.endswith(".tar") and _is_id(name[:-4])
            case _:
                return False
    match depth:
        case 0:
            return name == _PAYLOAD or (name == _JOB and not directory)
        case 1:
            return _is_id(name) if directory else name in _METADATA
        case 2:
            return directory and _is_id(name)
        case 3:
            return not directory and name.endswith(".part") and _is_id(name[:-5])
        case _:
            return False


def _walk(
    fd: int,
    mount: int,
    depth: int,
    layout: StagingLayout,
    *,
    delete: bool = False,
    hardlinks: set[tuple[int, int]] | None = None,
    cleanup_links: dict[tuple[int, int], list[int]] | None = None,
) -> int:
    """Inspect only the known job layout and never follow a link or mount."""
    used = 0
    if hardlinks is None and layout is StagingLayout.EXTRACTION:
        hardlinks = set()
    for name in os.listdir(fd):
        extracted = layout is StagingLayout.EXTRACTION and depth >= 2
        with _node(fd, name, mount, extracted=extracted) as (node, state):
            is_dir = stat.S_ISDIR(state.st_mode)
            if not _valid_child(name, is_dir, depth, layout):
                raise ArchiveError("The staging job contains an unknown artifact.")
            if (
                hardlinks is not None
                and stat.S_ISREG(state.st_mode)
                and state.st_nlink > 1
            ):
                identity = (state.st_dev, state.st_ino)
                if cleanup_links is not None:
                    counts = cleanup_links.setdefault(identity, [state.st_nlink, 0])
                    if counts[0] != state.st_nlink:
                        raise ArchiveError("A staging hard-link count changed.")
                    counts[1] += 1
                if identity not in hardlinks:
                    used += state.st_blocks * 512
                    hardlinks.add(identity)
            else:
                used += state.st_blocks * 512 if extracted else _allocated(state)
            if is_dir:
                if (
                    cleanup_links is not None
                    and extracted
                    and state.st_mode & 0o700 != 0o700
                ):
                    # An O_PATH descriptor pins this owned, same-mount directory.
                    # Restore traversal only inside the marked, locked job.
                    if not os.path.samestat(
                        os.fstat(node), os.stat(name, dir_fd=fd, follow_symlinks=False)
                    ):
                        raise ArchiveError(
                            "A staging directory was substituted before cleanup."
                        )
                    os.chmod(_fd_path(node), 0o700)
                with _directory(name, fd) as child:
                    if (
                        not os.path.samestat(os.fstat(child), state)
                        or _mount_id(child) != mount
                    ):
                        raise ArchiveError(
                            "A staging directory was replaced or crossed a mount."
                        )
                    used += _walk(
                        child,
                        mount,
                        depth + 1,
                        layout,
                        delete=delete,
                        hardlinks=hardlinks,
                        cleanup_links=cleanup_links,
                    )
            # Retain the marker if a restrictive extracted directory prevents cleanup.
            if delete and not (
                layout is StagingLayout.EXTRACTION and depth == 0 and name == _JOB
            ):
                if not os.path.samestat(
                    os.stat(name, dir_fd=fd, follow_symlinks=False), os.fstat(node)
                ):
                    raise ArchiveError(
                        "A staging artifact was substituted during cleanup."
                    )
                if is_dir:
                    os.rmdir(name, dir_fd=fd)
                else:
                    os.unlink(name, dir_fd=fd)
    return used


@contextmanager
def _node(
    parent: int, name: str, mount: int, *, extracted: bool = False
) -> Iterator[tuple[int, os.stat_result]]:
    node = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
    try:
        state = os.fstat(node)
        regular = stat.S_ISREG(state.st_mode) and (extracted or state.st_nlink == 1)
        allowed = (
            regular
            or stat.S_ISDIR(state.st_mode)
            or (extracted and stat.S_ISLNK(state.st_mode))
        )
        restricted_mode = 0o077
        if extracted:
            restricted_mode = 0o6000 if stat.S_ISDIR(state.st_mode) else 0o7000
        if (
            not allowed
            or state.st_uid != os.geteuid()
            or (stat.S_ISLNK(state.st_mode) and state.st_nlink != 1)
            or state.st_mode & restricted_mode
            or _mount_id(node) != mount
        ):
            raise ArchiveError(
                "Unsafe staging artifact or unexpected filesystem boundary."
            )
        yield node, state
    finally:
        os.close(node)


def _delete_job(root: int, job: int, name: str) -> None:
    if not os.path.samestat(
        os.stat(name, dir_fd=root, follow_symlinks=False), os.fstat(job)
    ):
        raise ArchiveError("The staging job was substituted.")
    layout = _job_layout(root, job)
    mount = _mount_id(root)
    if layout is StagingLayout.EXTRACTION:
        links: dict[tuple[int, int], list[int]] = {}
        _walk(job, mount, 0, layout, cleanup_links=links)
        if any(expected != seen for expected, seen in links.values()):
            raise ArchiveError("The cleanup tree contains a hard link outside the job.")
    else:
        _walk(job, mount, 0, layout)
    _walk(job, mount, 0, layout, delete=True)
    if layout is StagingLayout.EXTRACTION:
        os.unlink(_JOB, dir_fd=job)
    os.rmdir(name, dir_fd=root)


def _job_usage(root: int, name: str) -> int:
    with ExitStack() as opened:
        try:
            job, layout = opened.enter_context(_owned_job(root, name))
        except (OSError, ArchiveError):
            # Unrecognized entries are outside the managed job cap and still reduce f_bavail.
            return 0
        return _allocated(os.fstat(job)) + _walk(job, _mount_id(root), 0, layout)


def _allocated(state: os.stat_result) -> int:
    return max(state.st_size, state.st_blocks * 512)
