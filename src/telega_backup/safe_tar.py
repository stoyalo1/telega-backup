"""Stream GNU PAX and USTAR payloads into a private Linux extraction job."""

import errno
import os
import re
import stat
import tarfile
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from enum import StrEnum
from typing import BinaryIO

from .archive import _check_cancelled
from .errors import ArchiveError, StorageLimitExceeded
from .filesystem_metadata import ACCESS_ACL, DEFAULT_ACL, SELINUX, ArchivedMetadata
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
        self.offset = 0

    def read(self, size: int) -> bytes:
        data = bytearray()
        self._consume(size, data)
        return bytes(data)

    def skip(self, size: int) -> None:
        self._consume(size, None)

    def _consume(self, size: int, data: bytearray | None) -> None:
        while size:
            if not self.pending:
                block = next(self.blocks, None)
                if block is None:
                    raise ArchiveError(
                        "The TAR ended before the expected record length."
                    )
                self.pending = memoryview(block)
            take = min(size, len(self.pending))
            if data is not None:
                data.extend(self.pending[:take])
            self.pending = self.pending[take:]
            self.offset += take
            size -= take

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


class ArchiveEntryKind(StrEnum):
    FILE = "file"
    DIRECTORY = "directory"
    SYMLINK = "symlink"
    HARDLINK = "hardlink"


_KINDS = {
    tarfile.REGTYPE: ArchiveEntryKind.FILE,
    tarfile.AREGTYPE: ArchiveEntryKind.FILE,
    tarfile.DIRTYPE: ArchiveEntryKind.DIRECTORY,
    tarfile.SYMTYPE: ArchiveEntryKind.SYMLINK,
    tarfile.LNKTYPE: ArchiveEntryKind.HARDLINK,
}


@dataclass(frozen=True, slots=True)
class ArchiveEntry:
    """A validated TAR member in the authenticated archive's original order."""

    path: str
    kind: ArchiveEntryKind
    logical_bytes: int
    stored_bytes: int
    mode: int
    mtime_ns: int
    link_target: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "kind": self.kind.value,
            "logical_bytes": self.logical_bytes,
            "stored_bytes": self.stored_bytes,
            "mode": self.mode,
            "mtime_ns": self.mtime_ns,
            "link_target": self.link_target,
        }


@dataclass(frozen=True, slots=True)
class _TarMember:
    entry: ArchiveEntry
    path: tuple[str, ...]
    attrs: ArchivedMetadata
    ranges: tuple[tuple[int, int], ...]
    record_bytes: int


@dataclass(slots=True)
class _Entry:
    inode: tuple[int, int]
    kind: bytes
    metadata: ArchivedMetadata | None = None
    children: int = 0
    aliases: int = 1
    data_version: tuple[int, int, int] | None = None


@dataclass(slots=True)
class ExtractionBudget:
    remaining: int = _MAX_METADATA_BYTES

    def add(
        self, path: tuple[str, ...], attrs: ArchivedMetadata, link: str | None = None
    ) -> None:
        self.remaining -= 4 * len(link or "")
        self.remaining -= 768 + sum(96 + 4 * len(part) for part in path)
        self.remaining -= sum(
            160 + len(key) + len(value)
            for key, value in (*attrs.xattrs, *attrs.acl_text)
        )
        if self.remaining < 0:
            raise StorageLimitExceeded("The extraction metadata budget was exceeded.")


def _attributes(
    member: tarfile.TarInfo, pax: dict[bytes, bytes], warnings: set[str]
) -> ArchivedMetadata:
    if not 0 <= member.mode <= 0o7777:
        raise ArchiveError("A TAR member has an invalid permission mode.")
    uid = _number(pax[b"uid"]) if b"uid" in pax else member.uid
    gid = _number(pax[b"gid"]) if b"gid" in pax else member.gid
    if (uid, gid) != (os.geteuid(), os.getegid()):
        warnings.add("Foreign ownership was mapped to the recovery account.")
    if member.mode & 0o7000:
        warnings.add("Privileged mode bits were skipped.")
    xattrs: dict[bytes, bytes] = {}
    acls = []
    unsupported = 0
    for name, value in pax.items():
        if name.startswith(b"SCHILY.xattr."):
            key = name.removeprefix(b"SCHILY.xattr.")
            if key in xattrs and xattrs[key].removesuffix(b"\0") != value.removesuffix(
                b"\0"
            ):
                raise ArchiveError("Conflicting archived extended attributes.")
            xattrs[key] = value
            if not key.startswith(b"user."):
                warnings.add(
                    "Non-user extended attributes were skipped by the default policy."
                )
        elif name in (b"SCHILY.acl.access", b"SCHILY.acl.default"):
            acls.append(
                (ACCESS_ACL if name.endswith(b".access") else DEFAULT_ACL, value)
            )
            warnings.add("Archived ACLs were skipped by the default policy.")
        elif name == b"RHT.security.selinux":
            if SELINUX in xattrs and xattrs[SELINUX].removesuffix(
                b"\0"
            ) != value.removesuffix(b"\0"):
                raise ArchiveError("Conflicting archived SELinux labels.")
            xattrs[SELINUX] = value
            warnings.add("An archived SELinux label was skipped by the default policy.")
        elif name not in _PAX_FIELDS and name not in _SPARSE_KEYS:
            unsupported += 1
            warnings.add("Unsupported PAX metadata was skipped.")
    return ArchivedMetadata(
        uid,
        gid,
        member.mode,
        _mtime(member, pax),
        tuple(xattrs.items()),
        tuple(acls),
        unsupported,
    )


def _parse_member(
    header: tarfile.TarInfo,
    pax: dict[bytes, bytes],
    stream: _TarInput,
    seen: dict[tuple[str, ...], ArchiveEntry],
    warnings: set[str],
) -> _TarMember:
    kind = _KINDS.get(header.type)
    if kind is None:
        raise ArchiveError("A TAR member uses an unsupported or dangerous entry type.")
    sparse = {name for name in pax if name.startswith(b"GNU.sparse.")}
    if b"SCHILY.realsize" in pax or (
        sparse
        and (
            sparse != _SPARSE_KEYS
            or pax[b"GNU.sparse.major"] != b"1"
            or pax[b"GNU.sparse.minor"] != b"0"
            or kind is not ArchiveEntryKind.FILE
        )
    ):
        raise ArchiveError("Unsupported TAR sparse format.")
    name = os.fsdecode(
        pax.get(b"GNU.sparse.name", pax.get(b"path", os.fsencode(header.name)))
    )
    raw_size = _number(pax[b"size"]) if b"size" in pax else header.size
    if not 0 <= raw_size < 2**63 or (kind is not ArchiveEntryKind.FILE and raw_size):
        raise ArchiveError("A TAR member has an invalid data size.")
    directory = kind is ArchiveEntryKind.DIRECTORY
    path = (
        ()
        if directory and name in (".", "./")
        else _parts(name[:-1] if directory and name.endswith("/") else name)
    )
    if path in seen:
        raise ArchiveError("Duplicate or conflicting TAR member.")
    if path[:-1]:
        parent = seen.get(path[:-1])
        if parent is None or parent.kind is not ArchiveEntryKind.DIRECTORY:
            raise ArchiveError(
                "A TAR parent must be an earlier directory in this archive."
            )
    attrs = _attributes(header, pax, warnings)
    mode, mtime = attrs.mode & 0o777, attrs.mtime_ns
    link = None
    ranges: tuple[tuple[int, int], ...] = ()
    logical = 0
    if kind is ArchiveEntryKind.FILE:
        logical = _number(pax[b"GNU.sparse.realsize"]) if sparse else raw_size
        ranges = _sparse_map(stream, raw_size, logical) if sparse else ((0, raw_size),)
    elif kind in (ArchiveEntryKind.SYMLINK, ArchiveEntryKind.HARDLINK):
        link = os.fsdecode(pax.get(b"linkpath", os.fsencode(header.linkname)))
        if kind is ArchiveEntryKind.SYMLINK:
            _parts(link.rstrip("/"))
        else:
            prior = seen.get(_parts(link))
            if prior is None or prior.kind not in (
                ArchiveEntryKind.FILE,
                ArchiveEntryKind.HARDLINK,
            ):
                raise ArchiveError(
                    "A hard link must reference an earlier regular file in this archive."
                )
            link = (
                prior.link_target
                if prior.kind is ArchiveEntryKind.HARDLINK
                else prior.path
            )
            logical, mode, mtime = prior.logical_bytes, prior.mode, prior.mtime_ns
    item = ArchiveEntry(
        "/".join(path) or ".",
        kind,
        logical,
        sum(length for _, length in ranges),
        mode,
        mtime,
        link,
    )
    return _TarMember(item, path, attrs, ranges, raw_size)


def _scan_tar(
    blocks: Iterator[bytes],
    budget: ExtractionBudget,
    cancelled: CancellationCheck | None,
    *,
    consume: Callable[[_TarMember, _TarInput], None] | None = None,
    warnings: set[str] | None = None,
) -> tuple[ArchiveEntry, ...]:
    """Validate every member and exhaust the decoder before returning a listing."""
    stream = _TarInput(blocks)
    seen: dict[tuple[str, ...], ArchiveEntry] = {}
    if warnings is None:
        warnings = set()
    while True:
        _check_cancelled(cancelled)
        block = stream.read(_BLOCK)
        if block == _ZERO:
            stream.finish()
            return tuple(seen.values())
        header = _header(block)
        pax: dict[bytes, bytes] = {}
        if header.type == tarfile.XHDTYPE:
            if not 0 < header.size <= _MAX_PAX_BYTES:
                raise ArchiveError("A PAX header exceeds the metadata limit.")
            pax = _pax(stream.read(header.size))
            stream.padding(header.size)
            header = _header(stream.read(_BLOCK))
        member = _parse_member(header, pax, stream, seen, warnings)
        budget.add(member.path, member.attrs, member.entry.link_target)
        seen[member.path] = member.entry
        data_end = stream.offset + member.entry.stored_bytes
        if consume is not None:
            consume(member, stream)
        if stream.offset > data_end:
            raise ArchiveError("A TAR member consumed data outside its record.")
        stream.skip(data_end - stream.offset)
        stream.padding(member.record_bytes)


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

    def __init__(
        self, root: int, budget: ExtractionBudget, *, defer_metadata: bool = False
    ) -> None:
        self._mount = _mount_id(root)
        self._budget = budget
        self._defer_metadata = defer_metadata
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
        *,
        included: frozenset[str] | None = None,
        expected: Sequence[ArchiveEntry] | None = None,
    ) -> None:
        sequence = iter(expected) if expected is not None else None

        def consume(member: _TarMember, stream: _TarInput) -> None:
            if sequence is not None and member.entry != next(sequence, None):
                raise ArchiveError(
                    "The authenticated archive differs from the browsing results."
                )
            if included is None or member.entry.path in included:
                self._member(member, stream, root, job, cancelled)

        _scan_tar(
            blocks,
            self._budget,
            cancelled,
            consume=consume,
            warnings=None if self._defer_metadata else self.warnings,
        )
        if sequence is not None and next(sequence, None) is not None:
            raise ArchiveError(
                "The authenticated archive differs from the browsing results."
            )

    def _member(
        self,
        member: _TarMember,
        stream: _TarInput,
        root: int,
        job: StorageJob,
        cancelled: CancellationCheck | None,
    ) -> None:
        path, attrs, item = member.path, member.attrs, member.entry
        if not path:
            self._entries[()].metadata = attrs
            return
        job.preflight()
        with self._at_directory(root, path[:-1]) as parent:
            leaf = path[-1]
            if item.kind is ArchiveEntryKind.DIRECTORY:
                _private_subdirectory(parent, leaf)
                entry = _Entry(
                    _inode(os.stat(leaf, dir_fd=parent, follow_symlinks=False)),
                    tarfile.DIRTYPE,
                    attrs,
                )
            elif item.kind is ArchiveEntryKind.SYMLINK:
                if item.link_target is None:
                    raise ArchiveError("A symbolic link has no validated target.")
                entry = self._symlink(parent, leaf, item.link_target, attrs)
            elif item.kind is ArchiveEntryKind.HARDLINK:
                if item.link_target is None:
                    raise ArchiveError("A hard link has no validated target.")
                entry = self._hardlink(root, _parts(item.link_target), parent, leaf)
            else:
                entry = self._file(
                    parent,
                    leaf,
                    stream,
                    member.ranges,
                    item.logical_bytes,
                    attrs,
                    job,
                    cancelled,
                )
            self._entries[path] = entry
            self._entries[path[:-1]].children += 1
        job.preflight()

    def _symlink(
        self, parent: int, name: str, target: str, attrs: ArchivedMetadata
    ) -> _Entry:
        os.symlink(target, name, dir_fd=parent)
        if attrs.xattrs and not self._defer_metadata:
            self.warnings.add("Symbolic-link extended attributes were skipped.")
        inode = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
        try:
            entry = _Entry(_inode(os.fstat(inode)), tarfile.SYMTYPE, attrs)
            self._check_entry(inode, entry)
            if os.readlink("", dir_fd=inode) != target:
                raise ArchiveError("A staged symbolic link was substituted.")
            # The procfs magic link points to the held symlink inode itself.
            if not self._defer_metadata:
                os.utime(_fd_path(inode), ns=(attrs.mtime_ns, attrs.mtime_ns))
        finally:
            os.close(inode)
        return entry

    def _file(
        self,
        parent: int,
        name: str,
        stream: _TarInput,
        ranges: tuple[tuple[int, int], ...],
        logical_size: int,
        attrs: ArchivedMetadata,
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
            if self._defer_metadata:
                os.fsync(fd)
            else:
                self._apply(fd, attrs)
            state = os.fstat(fd)
            return _Entry(
                _inode(state),
                tarfile.REGTYPE,
                attrs if self._defer_metadata else None,
                data_version=(state.st_size, state.st_mtime_ns, state.st_ctime_ns)
                if self._defer_metadata
                else None,
            )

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
                if entry.data_version is not None:
                    state = os.fstat(inode)
                    if entry.data_version[:2] != (state.st_size, state.st_mtime_ns):
                        raise ArchiveError(
                            "An extracted file changed while its alias was created."
                        )
                    entry.data_version = (
                        state.st_size,
                        state.st_mtime_ns,
                        state.st_ctime_ns,
                    )
            finally:
                os.close(inode)
        return entry

    def _apply(self, fd: int, attrs: ArchivedMetadata) -> None:
        self._set_xattrs(fd, attrs)
        self._set_mode_and_time(fd, attrs)

    def _set_xattrs(self, fd: int, attrs: ArchivedMetadata) -> None:
        if os.fstat(fd).st_gid != os.getegid():
            os.fchown(fd, -1, os.getegid())
        _clear_acl(fd)
        for name, value in attrs.xattrs:
            if not name.startswith(b"user."):
                continue
            try:
                os.setxattr(fd, name, value)
            except OSError as error:
                if error.errno != errno.ENOTSUP:
                    raise
                self.warnings.add(
                    "User extended attributes are unavailable on the destination."
                )

    @staticmethod
    def _set_mode_and_time(fd: int, attrs: ArchivedMetadata) -> None:
        os.utime(fd, ns=(attrs.mtime_ns, attrs.mtime_ns))
        os.fchmod(fd, attrs.mode & 0o777)
        os.fsync(fd)

    def _check_entry(self, descriptor: int, expected: _Entry) -> os.stat_result:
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
            or (
                expected.data_version is not None
                and expected.data_version
                != (
                    state.st_size,
                    state.st_mtime_ns,
                    state.st_ctime_ns,
                )
            )
        ):
            raise ArchiveError(
                "An extracted entry was substituted or crossed a mount boundary."
            )
        return state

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

    def validate(self, root: int, cancelled: CancellationCheck | None) -> int:
        """Check each expected entry and reject any unregistered directory children."""
        allocated = 0
        linked: set[tuple[int, int]] = set()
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
                    allocated += os.fstat(node).st_blocks * 512
            else:
                with self._at_directory(root, path[:-1]) as parent:
                    fd = os.open(path[-1], os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
                    try:
                        state = self._check_entry(fd, entry)
                        if entry.inode not in linked:
                            allocated += state.st_blocks * 512
                            if entry.aliases > 1:
                                linked.add(entry.inode)
                    finally:
                        os.close(fd)
        return allocated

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
                    if entry.metadata is not None:
                        self._set_mode_and_time(node, entry.metadata)
                    else:
                        os.fsync(node)

    def prepare_directories(
        self, root: int, job: StorageJob, cancelled: CancellationCheck | None
    ) -> None:
        # Extended attributes can allocate blocks. Check caps while the tree is accessible.
        for path, entry in self._entries.items():
            _check_cancelled(cancelled)
            if (
                entry.kind == tarfile.DIRTYPE
                and entry.metadata is not None
                and entry.metadata.xattrs
            ):
                with self._at_directory(root, path) as descriptor:
                    self._set_xattrs(descriptor, entry.metadata)
                job.preflight()

    def metadata_entries(
        self,
    ) -> Iterator[
        tuple[
            tuple[str, ...],
            str,
            tuple[int, int],
            ArchivedMetadata | None,
            tuple[int, int, int] | None,
        ]
    ]:
        """Describe staged inode identities without duplicating hard-link operations."""
        seen: set[tuple[int, int]] = set()
        for path, entry in self._entries.items():
            metadata = entry.metadata if entry.inode not in seen else None
            seen.add(entry.inode)
            yield (
                path,
                _KINDS[entry.kind].value,
                entry.inode,
                metadata,
                entry.data_version,
            )
