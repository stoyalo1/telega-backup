"""Stream GNU PAX and USTAR payloads into a private Linux extraction job."""

import errno
import os
import re
import stat
import tarfile
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from typing import BinaryIO

from .archive import _check_cancelled
from .errors import ArchiveError, StorageLimitExceeded
from .storage import MAX_EXTRACTION_DEPTH, StorageJob, _directory, _fd_path, _mount_id
from .storage_provider import CancellationCheck

_BLOCK = tarfile.BLOCKSIZE
_ZERO = bytes(_BLOCK)
_MAX_PAX_BYTES = 1024 * 1024
_MAX_EXTENTS = 32_768
_MAX_METADATA_BYTES = 32 * 1024 * 1024
_SPARSE_KEYS = {
    b"GNU.sparse.major",
    b"GNU.sparse.minor",
    b"GNU.sparse.name",
    b"GNU.sparse.realsize",
}
_PAX_FIELDS = {
    b"path",
    b"linkpath",
    b"size",
    b"mtime",
    b"atime",
    b"ctime",
    b"uid",
    b"gid",
    b"uname",
    b"gname",
    b"hdrcharset",
    b"charset",
}

METADATA_LIMITATIONS = (
    "Ownership is mapped to the recovery account. Foreign UID and GID are skipped.",
    "ACLs, privileged mode bits, non-user extended attributes and security labels are skipped.",
    "Only modification times and filesystem-supported user extended attributes are restored.",
    "Special files, upward symbolic links, forward hard links and unsupported TAR extensions are rejected.",
    "Sparse files require GNU PAX sparse format 1.0 or a dense representation.",
)


class _TarInput:
    def __init__(self, blocks: Iterator[bytes]) -> None:
        self.blocks = blocks
        self.pending = memoryview(b"")

    def read(self, size: int) -> bytes:
        data = bytearray()
        while len(data) < size:
            if not self.pending:
                block = next(self.blocks, None)
                if block is None:
                    raise ArchiveError(
                        "The TAR ended before the expected record length."
                    )
                self.pending = memoryview(block)
            take = min(size - len(data), len(self.pending))
            data.extend(self.pending[:take])
            self.pending = self.pending[take:]
        return bytes(data)

    def padding(self, size: int) -> None:
        if self.read(-size % _BLOCK).strip(b"\0"):
            raise ArchiveError("A TAR record contains invalid padding.")

    def finish(self) -> None:
        if self.read(_BLOCK) != _ZERO or bytes(self.pending).strip(b"\0"):
            raise ArchiveError("Invalid TAR end marker or trailing data.")
        for block in self.blocks:
            if block.strip(b"\0"):
                raise ArchiveError("Unexpected data follows the TAR end marker.")
        # Exhaustion requires verified age and Zstandard exits and the protected TAR hash.


def _header(block: bytes) -> tarfile.TarInfo:
    try:
        return tarfile.TarInfo.frombuf(block, "utf-8", "surrogateescape")
    except (tarfile.TarError, ValueError, OverflowError):
        raise ArchiveError("Invalid TAR member header.") from None


def _number(value: bytes) -> int:
    if not value or len(value) > 19 or not value.isdigit():
        raise ArchiveError("Invalid TAR numeric field.")
    result = int(value)
    if result > 2**63 - 1:
        raise ArchiveError("A TAR numeric field exceeds the supported range.")
    return result


def _pax(data: bytes) -> dict[bytes, bytes]:
    attributes: dict[bytes, bytes] = {}
    offset = 0
    while offset < len(data):
        space = data.find(b" ", offset, offset + 9)
        if space < 0:
            raise ArchiveError("Invalid PAX record length.")
        end = offset + _number(data[offset:space])
        if not space + 3 < end <= len(data) or data[end - 1] != 10:
            raise ArchiveError("Invalid PAX record framing.")
        key, separator, value = data[space + 1 : end - 1].partition(b"=")
        if (
            not separator
            or not key
            or b"\0" in key
            or b"\n" in key
            or key in attributes
        ):
            raise ArchiveError("A PAX record is malformed or duplicated.")
        attributes[key] = value
        offset = end
    return attributes


def _mtime(member: tarfile.TarInfo, pax: dict[bytes, bytes]) -> int:
    value = pax.get(b"mtime")
    if value is None:
        result = int(member.mtime) * 10**9
    else:
        if not re.fullmatch(rb"-?[0-9]{1,10}(\.[0-9]{1,9})?", value):
            raise ArchiveError("Invalid TAR modification time.")
        seconds, _, fraction = value.lstrip(b"-").partition(b".")
        result = int(seconds) * 10**9 + int(fraction.ljust(9, b"0"))
        if value.startswith(b"-"):
            result = -result
    if not -(2**63) <= result < 2**63:
        raise ArchiveError("A TAR modification time exceeds the supported range.")
    return result


def _parts(name: str) -> tuple[str, ...]:
    if name.startswith("./"):
        name = name[2:]
    parts = tuple(name.split("/"))
    if (
        len(parts) > MAX_EXTRACTION_DEPTH
        or len(os.fsencode(name)) > 4095
        or any(
            part in ("", ".", "..") or "\0" in part or len(os.fsencode(part)) > 255
            for part in parts
        )
    ):
        raise ArchiveError(
            "Absolute, non-canonical or escaping TAR paths are forbidden."
        )
    return parts


def _sparse_map(
    stream: _TarInput, stored: int, logical: int
) -> tuple[tuple[int, int], ...]:
    pending = b""
    consumed = 0

    def number() -> int:
        nonlocal pending, consumed
        while b"\n" not in pending:
            if len(pending) > 19 or consumed + _BLOCK > min(stored, _MAX_PAX_BYTES * 2):
                raise ArchiveError("Invalid GNU sparse map framing.")
            pending += stream.read(_BLOCK)
            consumed += _BLOCK
        value, _, pending = pending.partition(b"\n")
        return _number(value)

    count = number()
    if count > _MAX_EXTENTS:
        raise ArchiveError("A GNU sparse map has too many extents.")
    ranges = []
    end = total = 0
    for _ in range(count):
        offset, length = number(), number()
        if offset < end or offset + length > logical:
            raise ArchiveError("A GNU sparse extent overlaps or exceeds the file.")
        end = offset + length
        total += length
        ranges.append((offset, length))
    if pending.strip(b"\0") or total != stored - consumed:
        raise ArchiveError("GNU sparse data differs from the extent map.")
    return tuple(ranges)


@dataclass(frozen=True, slots=True)
class _Attributes:
    mode: int
    mtime_ns: int
    xattrs: tuple[tuple[bytes, bytes], ...]


@dataclass(slots=True)
class _Entry:
    inode: tuple[int, int]
    kind: bytes
    directory_metadata: _Attributes | None = None
    children: int = 0
    aliases: int = 1


@dataclass(slots=True)
class ExtractionBudget:
    remaining: int = _MAX_METADATA_BYTES

    def add(self, path: tuple[str, ...], attrs: _Attributes) -> None:
        self.remaining -= 768 + sum(96 + 4 * len(part) for part in path)
        self.remaining -= sum(
            160 + len(key) + len(value) for key, value in attrs.xattrs
        )
        if self.remaining < 0:
            raise StorageLimitExceeded("The extraction metadata budget was exceeded.")


def _inode(state: os.stat_result) -> tuple[int, int]:
    return state.st_dev, state.st_ino


def _clear_acl(fd: int) -> None:
    for name in ("system.posix_acl_access", "system.posix_acl_default"):
        try:
            os.removexattr(fd, name)
        except OSError as error:
            if error.errno not in (errno.ENODATA, errno.ENOTSUP):
                raise


def _private_subdirectory(parent: int, name: str) -> None:
    os.mkdir(name, 0o700, dir_fd=parent)
    with _directory(name, parent) as child:
        _clear_acl(child)
        os.fchmod(child, 0o700)
        if os.fstat(child).st_gid != os.getegid():
            os.fchown(child, -1, os.getegid())


class ExtractionTree:
    """Validate entries as they are written and check staged inode identities at commit."""

    def __init__(self, root: int, budget: ExtractionBudget) -> None:
        self._mount = _mount_id(root)
        self._budget = budget
        self._entries: dict[tuple[str, ...], _Entry] = {
            (): _Entry(_inode(os.fstat(root)), tarfile.DIRTYPE)
        }
        self.warnings: set[str] = set()

    def extract(
        self,
        blocks: Iterator[bytes],
        root: int,
        job: StorageJob,
        cancelled: CancellationCheck | None,
    ) -> None:
        stream = _TarInput(blocks)
        while True:
            _check_cancelled(cancelled)
            block = stream.read(_BLOCK)
            if block == _ZERO:
                stream.finish()
                return
            member = _header(block)
            pax: dict[bytes, bytes] = {}
            if member.type == tarfile.XHDTYPE:
                if not 0 < member.size <= _MAX_PAX_BYTES:
                    raise ArchiveError("A PAX header exceeds the metadata limit.")
                pax = _pax(stream.read(member.size))
                stream.padding(member.size)
                member = _header(stream.read(_BLOCK))
            self._member(member, pax, stream, root, job, cancelled)

    def _attrs(self, member: tarfile.TarInfo, pax: dict[bytes, bytes]) -> _Attributes:
        if not 0 <= member.mode <= 0o7777:
            raise ArchiveError("A TAR member has an invalid permission mode.")
        uid = _number(pax[b"uid"]) if b"uid" in pax else member.uid
        gid = _number(pax[b"gid"]) if b"gid" in pax else member.gid
        if (uid, gid) != (os.geteuid(), os.getegid()):
            self.warnings.add("Foreign ownership was mapped to the recovery account.")
        if member.mode & 0o7000:
            self.warnings.add("Privileged mode bits were skipped.")
        xattrs = []
        for name, value in pax.items():
            if name.startswith(b"SCHILY.xattr.user."):
                key = name.removeprefix(b"SCHILY.xattr.")
                if not 5 < len(key) <= 255 or len(value) > 65536:
                    raise ArchiveError(
                        "A user extended attribute exceeds its permitted size."
                    )
                xattrs.append((key, value))
            elif name not in _PAX_FIELDS and name not in _SPARSE_KEYS:
                self.warnings.add("Unsupported PAX metadata was skipped.")
        return _Attributes(member.mode & 0o777, _mtime(member, pax), tuple(xattrs))

    def _member(
        self,
        member: tarfile.TarInfo,
        pax: dict[bytes, bytes],
        stream: _TarInput,
        root: int,
        job: StorageJob,
        cancelled: CancellationCheck | None,
    ) -> None:
        kind = member.type
        if kind not in (
            tarfile.REGTYPE,
            tarfile.AREGTYPE,
            tarfile.DIRTYPE,
            tarfile.SYMTYPE,
            tarfile.LNKTYPE,
        ):
            raise ArchiveError(
                "A TAR member uses an unsupported or dangerous entry type."
            )
        sparse = {name for name in pax if name.startswith(b"GNU.sparse.")}
        if b"SCHILY.realsize" in pax or (
            sparse
            and (
                sparse != _SPARSE_KEYS
                or pax[b"GNU.sparse.major"] != b"1"
                or pax[b"GNU.sparse.minor"] != b"0"
                or kind not in (tarfile.REGTYPE, tarfile.AREGTYPE)
            )
        ):
            raise ArchiveError("Unsupported TAR sparse format.")
        name = os.fsdecode(
            pax.get(b"GNU.sparse.name", pax.get(b"path", os.fsencode(member.name)))
        )
        raw_size = _number(pax[b"size"]) if b"size" in pax else member.size
        regular = kind in (tarfile.REGTYPE, tarfile.AREGTYPE)
        if raw_size < 0 or (not regular and raw_size):
            raise ArchiveError("A TAR member has an invalid data size.")
        path: tuple[str, ...]
        if name in (".", "./") and kind == tarfile.DIRTYPE:
            path = ()
        else:
            path = _parts(
                name[:-1] if kind == tarfile.DIRTYPE and name.endswith("/") else name
            )
        attrs = self._attrs(member, pax)
        self._budget.add(path, attrs)
        if not path:
            if self._entries[()].directory_metadata is not None:
                raise ArchiveError("Duplicate root directory in the TAR.")
            self._entries[()].directory_metadata = attrs
            return
        if path in self._entries:
            raise ArchiveError("Duplicate or conflicting TAR member.")
        link = os.fsdecode(pax.get(b"linkpath", os.fsencode(member.linkname)))
        job.preflight()
        with self._at_directory(root, path[:-1]) as parent:
            leaf = path[-1]
            if kind == tarfile.DIRTYPE:
                _private_subdirectory(parent, leaf)
                entry = _Entry(
                    _inode(os.stat(leaf, dir_fd=parent, follow_symlinks=False)),
                    kind,
                    attrs,
                )
            elif kind == tarfile.SYMTYPE:
                _parts(link.rstrip("/"))
                os.symlink(link, leaf, dir_fd=parent)
                if attrs.xattrs:
                    self.warnings.add("Symbolic-link extended attributes were skipped.")
                inode = os.open(leaf, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
                try:
                    entry = _Entry(_inode(os.fstat(inode)), kind)
                    self._check_entry(inode, entry)
                    if os.readlink("", dir_fd=inode) != link:
                        raise ArchiveError("A staged symbolic link was substituted.")
                    # The procfs magic link points to the held symlink inode itself.
                    os.utime(_fd_path(inode), ns=(attrs.mtime_ns, attrs.mtime_ns))
                finally:
                    os.close(inode)
            elif kind == tarfile.LNKTYPE:
                entry = self._hardlink(root, _parts(link), parent, leaf)
            else:
                logical = _number(pax[b"GNU.sparse.realsize"]) if sparse else raw_size
                ranges = (
                    _sparse_map(stream, raw_size, logical)
                    if sparse
                    else ((0, raw_size),)
                )
                entry = self._file(
                    parent, leaf, stream, ranges, logical, attrs, job, cancelled
                )
            self._entries[path] = entry
            self._entries[path[:-1]].children += 1
        stream.padding(raw_size)
        job.preflight()

    def _file(
        self,
        parent: int,
        name: str,
        stream: _TarInput,
        ranges: tuple[tuple[int, int], ...],
        logical_size: int,
        attrs: _Attributes,
        job: StorageJob,
        cancelled: CancellationCheck | None,
    ) -> _Entry:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(name, flags, 0o600, dir_fd=parent)
        with os.fdopen(fd, "wb", buffering=0) as target:
            for offset, length in ranges:
                target.seek(offset)
                self._copy(stream, target, length, job, cancelled)
            target.truncate(logical_size)
            self._apply(fd, attrs)
            return _Entry(_inode(os.fstat(fd)), tarfile.REGTYPE)

    @staticmethod
    def _copy(
        stream: _TarInput,
        target: BinaryIO,
        size: int,
        job: StorageJob,
        cancelled: CancellationCheck | None,
    ) -> None:
        while size:
            _check_cancelled(cancelled)
            chunk = stream.read(min(size, job.policy.buffer_size, 1024 * 1024))
            job.write(target, chunk)
            size -= len(chunk)

    def _hardlink(
        self, root: int, source: tuple[str, ...], parent: int, name: str
    ) -> _Entry:
        entry = self._entries.get(source)
        if entry is None or entry.kind != tarfile.REGTYPE:
            raise ArchiveError(
                "A hard link must reference an earlier regular file in this archive."
            )
        with self._at_directory(root, source[:-1]) as source_parent:
            inode = os.open(source[-1], os.O_PATH | os.O_NOFOLLOW, dir_fd=source_parent)
            try:
                self._check_entry(inode, entry)
                # Link the verified inode, even if the source pathname changes concurrently.
                os.link(_fd_path(inode), name, dst_dir_fd=parent, follow_symlinks=True)
                entry.aliases += 1
            finally:
                os.close(inode)
        return entry

    def _apply(self, fd: int, attrs: _Attributes) -> None:
        self._set_xattrs(fd, attrs)
        self._set_mode_and_time(fd, attrs)

    def _set_xattrs(self, fd: int, attrs: _Attributes) -> None:
        if os.fstat(fd).st_gid != os.getegid():
            os.fchown(fd, -1, os.getegid())
        _clear_acl(fd)
        for name, value in attrs.xattrs:
            try:
                os.setxattr(fd, name, value)
            except OSError as error:
                if error.errno != errno.ENOTSUP:
                    raise
                self.warnings.add(
                    "User extended attributes are unavailable on the destination."
                )

    @staticmethod
    def _set_mode_and_time(fd: int, attrs: _Attributes) -> None:
        os.utime(fd, ns=(attrs.mtime_ns, attrs.mtime_ns))
        os.fchmod(fd, attrs.mode)
        os.fsync(fd)

    def _check_entry(self, descriptor: int, expected: _Entry) -> None:
        state = os.fstat(descriptor)
        expected_type = {
            tarfile.REGTYPE: stat.S_IFREG,
            tarfile.DIRTYPE: stat.S_IFDIR,
            tarfile.SYMTYPE: stat.S_IFLNK,
        }
        if (
            _inode(state) != expected.inode
            or _mount_id(descriptor) != self._mount
            or stat.S_IFMT(state.st_mode) != expected_type[expected.kind]
            or state.st_uid != os.geteuid()
            or (expected.kind != tarfile.DIRTYPE and state.st_nlink != expected.aliases)
        ):
            raise ArchiveError(
                "An extracted entry was substituted or crossed a mount boundary."
            )

    @contextmanager
    def _at_directory(self, root: int, path: tuple[str, ...]) -> Iterator[int]:
        self._check_entry(root, self._entries[()])
        with ExitStack() as opened:
            for depth, name in enumerate(path, 1):
                entry = self._entries.get(path[:depth])
                if entry is None or entry.kind != tarfile.DIRTYPE:
                    raise ArchiveError(
                        "A TAR parent must be an earlier directory in this archive."
                    )
                root = opened.enter_context(_directory(name, root))
                self._check_entry(root, entry)
            yield root

    def validate(self, root: int, cancelled: CancellationCheck | None) -> None:
        """Check each expected entry and reject any unregistered directory children."""
        for path, entry in self._entries.items():
            _check_cancelled(cancelled)
            if entry.kind == tarfile.DIRTYPE:
                with (
                    self._at_directory(root, path) as node,
                    os.scandir(node) as children,
                ):
                    if sum(1 for _ in children) != entry.children:
                        raise ArchiveError(
                            "An extraction directory contains an unexpected entry."
                        )
            else:
                with self._at_directory(root, path[:-1]) as parent:
                    fd = os.open(path[-1], os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
                    try:
                        self._check_entry(fd, entry)
                    finally:
                        os.close(fd)

    def finish_directories(
        self, root: int, cancelled: CancellationCheck | None
    ) -> None:
        """Finalize exact modes only after traversal and storage checks are complete."""
        # Parents are registered first. Finalizing descendants first permits read-only
        # and mode-zero directories without needing to traverse them afterwards.
        for path in reversed(self._entries):
            _check_cancelled(cancelled)
            entry = self._entries[path]
            if entry.kind == tarfile.DIRTYPE:
                with self._at_directory(root, path) as node:
                    if entry.directory_metadata is not None:
                        self._set_mode_and_time(node, entry.directory_metadata)
                    else:
                        os.fsync(node)

    def prepare_directories(
        self, root: int, job: StorageJob, cancelled: CancellationCheck | None
    ) -> None:
        # Extended attributes can allocate blocks. Check caps while the tree is accessible.
        for path, entry in self._entries.items():
            _check_cancelled(cancelled)
            if entry.directory_metadata is not None and entry.directory_metadata.xattrs:
                with self._at_directory(root, path) as descriptor:
                    self._set_xattrs(descriptor, entry.directory_metadata)
                job.preflight()
