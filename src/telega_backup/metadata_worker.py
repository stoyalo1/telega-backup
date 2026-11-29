"""One-shot Linux filesystem metadata worker for an authorized recovery job."""

from __future__ import annotations

import argparse
import base64
import binascii
import ctypes
import errno
import fcntl
import json
import os
import re
import select
import socket
import stat
import struct
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .errors import ArchiveError
from .filesystem_metadata import (
    ACCESS_ACL,
    CHOWN,
    DAC_OVERRIDE,
    DEFAULT_ACL,
    FILE_CAPS,
    FOWNER,
    FSETID,
    SELINUX,
    SETFCAP,
    ArchivedMetadata,
    MetadataError,
    MetadataPolicy,
    MetadataUnavailable,
    PlannedMetadata,
    filesystem_metadata_capabilities,
    linux_capabilities,
    numeric_id,
    plan_entry,
    verify_mode,
)
from .storage import (
    MAX_EXTRACTION_DEPTH,
    StagingLayout,
    _directory,
    _fd_path,
    _has_marker,
    _is_id,
    _job_layout,
    _marker,
    _mount_id,
)

_MAX_REQUEST = 64 * 1024**2
_MAX_RECEIPT = 16 * 1024
_TYPES = {"file": stat.S_IFREG, "directory": stat.S_IFDIR, "symlink": stat.S_IFLNK}
_GUARD = Callable[[], object]


@dataclass(frozen=True, slots=True)
class MetadataNode:
    path: tuple[str, ...]
    kind: str
    device: int
    inode: int
    attributes: ArchivedMetadata | None = None
    data_version: tuple[int, int, int] | None = None

    def __post_init__(self) -> None:
        if (
            len(self.path) > MAX_EXTRACTION_DEPTH + 2
            or any(
                part in ("", ".", "..")
                or "/" in part
                or "\0" in part
                or len(os.fsencode(part)) > 255
                for part in self.path
            )
            or any(not _is_id(part) for part in self.path[:2])
            or self.kind not in _TYPES
            or (len(self.path) <= 2 and self.kind != "directory")
            or (self.kind == "file") != (self.data_version is not None)
            or (
                self.data_version is not None
                and (
                    len(self.data_version) != 3
                    or any(type(value) is not int for value in self.data_version)
                )
            )
            or (
                len(self.path) < 2
                and (self.kind != "directory" or self.attributes is not None)
            )
            or any(
                type(number) is not int or not 0 <= number < 2**64
                for number in (self.device, self.inode)
            )
        ):
            raise MetadataError("The metadata plan contains an invalid staging node.")

    @classmethod
    def directory(cls, path: tuple[str, ...], fd: int) -> MetadataNode:
        state = os.fstat(fd)
        return cls(path, "directory", state.st_dev, state.st_ino)

    def encode(self) -> tuple[object, ...]:
        attrs = self.attributes
        encoded = (
            None
            if attrs is None
            else (
                attrs.uid,
                attrs.gid,
                attrs.mode,
                attrs.mtime_ns,
                _encode_pairs(attrs.xattrs),
                _encode_pairs(attrs.acl_text),
                attrs.unsupported,
            )
        )
        return self.path, self.kind, self.device, self.inode, encoded, self.data_version

    @classmethod
    def decode(cls, row: object) -> MetadataNode:
        if not isinstance(row, list) or len(row) != 6:
            raise MetadataError("Invalid structured metadata plan node.")
        path, kind, dev, inode, metadata, data_version = row
        if (
            not isinstance(path, list)
            or any(not isinstance(part, str) for part in path)
            or not isinstance(kind, str)
        ):
            raise MetadataError("Invalid structured metadata plan path or type.")
        attributes = None
        if metadata is not None:
            if not isinstance(metadata, list) or len(metadata) != 7:
                raise MetadataError("Invalid structured archived metadata.")
            uid, gid, mode, mtime, attrs, acls, unknown = metadata
            attributes = ArchivedMetadata(
                uid,
                gid,
                mode,
                mtime,
                _decode_pairs(attrs),
                _decode_pairs(acls),
                unknown,
            )
        if data_version is not None and (
            not isinstance(data_version, list) or len(data_version) != 3
        ):
            raise MetadataError("Invalid staged file version.")
        return cls(
            tuple(path),
            kind,
            dev,
            inode,
            attributes,
            tuple(data_version) if data_version is not None else None,
        )


def _encode_pairs(values: tuple[tuple[bytes, bytes], ...]) -> list[tuple[str, str]]:
    return [
        (
            base64.b64encode(name).decode("ascii"),
            base64.b64encode(value).decode("ascii"),
        )
        for name, value in values
    ]


def _decode_pairs(pairs: object) -> tuple[tuple[bytes, bytes], ...]:
    if not isinstance(pairs, list):
        raise MetadataError("Invalid structured extended attributes.")
    try:
        return tuple(
            (
                base64.b64decode(name, validate=True),
                base64.b64decode(value, validate=True),
            )
            for name, value in pairs
        )
    except (binascii.Error, TypeError, ValueError):
        raise MetadataError("Invalid structured extended attributes.") from None


@dataclass(frozen=True, slots=True)
class MetadataReceipt:
    verified: dict[str, int]
    omitted_by_policy: dict[str, int]
    unsupported: dict[str, int]
    capabilities: dict[str, str | bool]
    allocated_bytes: int

    def to_dict(self) -> dict[str, object]:
        return {
            "verified": self.verified,
            "omitted_by_policy": self.omitted_by_policy,
            "unsupported": self.unsupported,
            "capabilities": self.capabilities,
            "allocated_bytes": self.allocated_bytes,
        }


class _Tree:
    def __init__(self, nodes: tuple[MetadataNode, ...], mount: int) -> None:
        self.nodes = {node.path: node for node in nodes}
        self.mount = mount
        self.children: dict[tuple[str, ...], set[str]] = {}
        self.aliases = Counter(
            (node.device, node.inode) for node in nodes if node.kind != "directory"
        )
        if len(self.nodes) != len(nodes) or () not in self.nodes:
            raise MetadataError(
                "The metadata plan is missing its root or repeats a path."
            )
        for path in self.nodes:
            if path:
                parent = self.nodes.get(path[:-1])
                if parent is None or parent.kind != "directory":
                    raise MetadataError("The metadata plan has an invalid parent.")
                self.children.setdefault(path[:-1], set()).add(path[-1])
        seen: Counter[tuple[int, int]] = Counter(
            (node.device, node.inode) for node in nodes if node.attributes is not None
        )
        if (
            any(count > 1 for count in seen.values())
            or any(
                node.kind == "symlink" and self.aliases[node.device, node.inode] != 1
                for node in nodes
            )
            or any(
                node.kind != "directory" and seen[node.device, node.inode] != 1
                for node in nodes
            )
        ):
            raise MetadataError("The metadata plan has conflicting inode operations.")

    def verify(self, fd: int, node: MetadataNode, owner: int | None) -> os.stat_result:
        state = os.fstat(fd)
        if (
            (state.st_dev, state.st_ino) != (node.device, node.inode)
            or stat.S_IFMT(state.st_mode) != _TYPES[node.kind]
            or _mount_id(fd) != self.mount
            or (owner is not None and state.st_uid != owner)
            or (
                owner is not None
                and node.data_version is not None
                and node.data_version
                != (
                    state.st_size,
                    state.st_mtime_ns,
                    state.st_ctime_ns,
                )
            )
            or (
                node.kind != "directory"
                and state.st_nlink != self.aliases[node.device, node.inode]
            )
        ):
            raise MetadataError("A staging inode, link count or mount changed.")
        return state

    def walk(
        self,
        root: int,
        action: Callable[[int, MetadataNode], None],
        *,
        owner: int | None,
        guard: _GUARD,
        delete: bool = False,
    ) -> None:
        def visit(
            fd: int, path: tuple[str, ...], ancestry: tuple[tuple[int, str, int], ...]
        ) -> None:
            guard()
            for parent, name, child_fd in ancestry:
                self.binding(parent, name, child_fd)
            node = self.nodes[path]
            self.verify(fd, node, owner)
            if node.kind == "directory":
                names = self.children.get(path, set())
                if set(os.listdir(fd)) != names:
                    raise MetadataError(
                        "The staging directory contents differ from the plan."
                    )
                for name in sorted(names):
                    child = self.nodes[(*path, name)]
                    flags = os.O_NOFOLLOW | (
                        os.O_DIRECTORY | os.O_RDONLY
                        if child.kind == "directory"
                        else os.O_PATH
                    )
                    nested = os.open(name, flags, dir_fd=fd)
                    try:
                        visit(nested, child.path, (*ancestry, (fd, name, nested)))
                        if delete:
                            self.binding(fd, name, nested)
                            if child.kind == "directory":
                                os.rmdir(name, dir_fd=fd)
                            else:
                                os.unlink(name, dir_fd=fd)
                                self.aliases[child.device, child.inode] -= 1
                    finally:
                        os.close(nested)
            guard()
            for parent, name, child_fd in ancestry:
                self.binding(parent, name, child_fd)
            action(fd, node)

        visit(root, (), ())

    @staticmethod
    def binding(parent: int, name: str, node: int) -> None:
        if not os.path.samestat(
            os.fstat(node), os.stat(name, dir_fd=parent, follow_symlinks=False)
        ):
            raise MetadataError("A staging entry was substituted.")


def _symlink_owner(fd: int, uid: int, gid: int) -> None:
    # AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW changes the pinned symlink, never its target.
    chown = ctypes.CDLL(None, use_errno=True).fchownat
    chown.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
        ctypes.c_uint,
        ctypes.c_int,
    ]
    chown.restype = ctypes.c_int
    if chown(fd, b"", uid, gid, 0x1000 | 0x100):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _verify_xattr(fd: int, name: bytes, expected: bytes) -> None:
    value = os.getxattr(fd, name)
    if name == SELINUX:
        value, expected = value.removesuffix(b"\0"), expected.removesuffix(b"\0")
    if value != expected:
        raise MetadataError("An extended attribute differs from its authorized value.")


def _apply(
    fd: int, target: PlannedMetadata, kind: str, *, final_readback: bool
) -> None:
    current = os.fstat(fd)
    owner_changed = (current.st_uid, current.st_gid) != (target.uid, target.gid)
    if kind == "symlink":
        if owner_changed:
            _symlink_owner(fd, target.uid, target.gid)
        os.utime(_fd_path(fd), ns=(target.mtime_ns, target.mtime_ns))
        verify_mode(os.fstat(fd), target)
        return
    if owner_changed:
        os.fchown(fd, target.uid, target.gid)
    for name, value in target.xattrs:
        if name in (FILE_CAPS, SELINUX):
            continue
        os.setxattr(fd, name, value)
        _verify_xattr(fd, name, value)
    os.utime(fd, ns=(target.mtime_ns, target.mtime_ns))
    os.fchmod(fd, target.mode)
    for name, value in target.xattrs:
        if name in (FILE_CAPS, SELINUX):
            os.setxattr(fd, name, value)
        if final_readback or name in (ACCESS_ACL, DEFAULT_ACL):
            _verify_xattr(fd, name, value)
    verify_mode(os.fstat(fd), target)
    os.fsync(fd)


def _require_capabilities(policy: MetadataPolicy) -> None:
    required = {CHOWN, DAC_OVERRIDE, FOWNER}
    if policy.special_bits & 0o2000:
        required.add(FSETID)
    if policy.file_capabilities:
        required.add(SETFCAP)
    if not required <= linux_capabilities():
        raise MetadataUnavailable(
            "The metadata worker lacks required effective Linux capabilities."
        )


def _run_plan(
    root: int,
    tree: _Tree,
    policy: MetadataPolicy,
    current: tuple[int, int],
    guard: _GUARD,
    *,
    privileged: bool,
) -> MetadataReceipt:
    tree.walk(root, lambda fd, node: None, owner=current[0], guard=guard)
    capabilities = filesystem_metadata_capabilities(root)
    plans = {
        node.path: plan_entry(node.attributes, node.kind, policy, current)
        for node in tree.nodes.values()
        if node.attributes is not None
    }
    operations = Counter(item for plan in plans.values() for item in plan.operations())
    if operations["selinux_label"] and not capabilities["selinux_active"]:
        raise MetadataUnavailable("The destination has no active SELinux support.")
    for names, feature in (
        (("user_xattr",), "user_xattrs"),
        (("access_acl", "default_acl"), "posix_acls"),
        (("file_capability",), "file_capabilities"),
    ):
        if (
            any(operations[name] for name in names)
            and capabilities[feature] == "unsupported"
        ):
            raise MetadataUnavailable(
                "The destination reports required filesystem metadata as unsupported."
            )
    verified: Counter[str] = Counter()
    allocated: dict[tuple[int, int], int] = {}

    def apply(fd: int, node: MetadataNode) -> None:
        guard()
        tree.verify(fd, node, None)
        target = plans.get(node.path)
        if target is not None:
            if node.kind == "file":
                data = os.open(_fd_path(fd), os.O_RDONLY | os.O_NONBLOCK)
                try:
                    tree.verify(data, node, current[0])
                    _apply(data, target, node.kind, final_readback=privileged)
                finally:
                    os.close(data)
            else:
                _apply(fd, target, node.kind, final_readback=privileged)
            verified.update(target.operations())
        elif node.kind == "directory":
            os.fsync(fd)
        state = tree.verify(fd, node, None)
        allocated[state.st_dev, state.st_ino] = state.st_blocks * 512

    try:
        tree.walk(root, apply, owner=None, guard=guard)
        if privileged:
            tree.walk(root, lambda fd, node: None, owner=None, guard=guard)
    except OSError as error:
        if error.errno in (errno.ENOTSUP, errno.EPERM, errno.EACCES):
            raise MetadataUnavailable(
                "The filesystem or kernel policy rejected required metadata."
            ) from None
        if error.errno in (errno.ENOSPC, errno.EDQUOT):
            raise MetadataError(
                "Storage was exhausted while applying required metadata."
            ) from None
        raise MetadataError(
            "Required metadata could not be written or read back on this filesystem."
        ) from None
    return MetadataReceipt(
        dict(verified),
        dict(Counter(item for plan in plans.values() for item in plan.omitted)),
        dict(Counter(item for plan in plans.values() for item in plan.unsupported)),
        capabilities,
        sum(allocated.values()),
    )


def apply_local(
    root: int,
    nodes: tuple[MetadataNode, ...],
    policy: MetadataPolicy,
    guard: _GUARD,
) -> MetadataReceipt:
    if policy.requires_worker:
        raise MetadataError(
            "This metadata policy requires an independently authorized worker."
        )
    return _run_plan(
        root,
        _Tree(nodes, _mount_id(root)),
        policy,
        (os.geteuid(), os.getegid()),
        guard,
        privileged=False,
    )


def _read_frame(
    connection: socket.socket, limit: int, deadline: float, guard: _GUARD
) -> object:
    def read(size: int) -> bytearray:
        data = bytearray()
        while len(data) < size:
            guard()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise MetadataError("The metadata worker transaction timed out.")
            if not select.select([connection], [], [], min(remaining, 0.25))[0]:
                continue
            chunk = connection.recv(min(size - len(data), 1024**2))
            if not chunk:
                raise MetadataError("The metadata worker connection closed.")
            data.extend(chunk)
        return data

    size = struct.unpack("!I", read(4))[0]
    if not 0 < size <= limit:
        raise MetadataError("The metadata message exceeded its size limit.")
    try:
        return json.loads(read(size), object_pairs_hook=_unique)
    except (ValueError, UnicodeError, RecursionError):
        raise MetadataError("Invalid structured metadata message.") from None


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    values = dict(pairs)
    if len(values) != len(pairs):
        raise MetadataError("The metadata message contains duplicate keys.")
    return values


def _send(connection: socket.socket, record: object, limit: int) -> None:
    payload = json.dumps(record, separators=(",", ":")).encode("ascii")
    if len(payload) > limit:
        raise MetadataError("The metadata message exceeded its size limit.")
    connection.sendall(struct.pack("!I", len(payload)))
    connection.sendall(payload)


def _peer(connection: socket.socket) -> tuple[int, int]:
    info = connection.getsockopt(
        socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
    )
    _, uid, gid = struct.unpack("3i", info)
    return uid, gid


@dataclass(frozen=True, slots=True)
class _WorkerSession:
    connection: socket.socket
    deadline: float

    def prepare(
        self,
        job_name: str,
        index_sha256: str,
        nodes: tuple[MetadataNode, ...],
        policy: MetadataPolicy,
        guard: _GUARD,
    ) -> MetadataReceipt:
        try:
            _send(
                self.connection,
                {
                    "version": 1,
                    "job": job_name,
                    "index_sha256": index_sha256,
                    "policy": policy.to_dict(),
                    "nodes": [node.encode() for node in nodes],
                },
                _MAX_REQUEST,
            )
            record = _read_frame(self.connection, _MAX_RECEIPT, self.deadline, guard)
        except OSError:
            raise MetadataError("The metadata worker connection failed.") from None
        if not isinstance(record, dict) or record.get("status") != "verified":
            if isinstance(record, dict) and record.get("reason") == "unavailable":
                raise MetadataUnavailable(
                    "The worker or destination cannot apply required metadata."
                )
            raise MetadataError(
                "The metadata worker refused the plan or could not verify the required metadata."
            )
        return _receipt(record)


@dataclass(frozen=True, slots=True)
class MetadataWorker:
    """Client for an operator-started one-shot worker on a private Unix socket."""

    socket_path: Path
    timeout: float = 120
    worker_uid: int = 0

    @contextmanager
    def session(self) -> Iterator[_WorkerSession]:
        if not 0 < self.timeout <= 1800:
            raise MetadataError(
                "The metadata client requires a bounded worker timeout."
            )
        deadline = time.monotonic() + self.timeout
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            try:
                connection.settimeout(self.timeout)
                connection.connect(str(self.socket_path))
                if _peer(connection)[0] != self.worker_uid:
                    raise MetadataError(
                        "The metadata worker has an unexpected identity."
                    )
            except OSError:
                raise MetadataError("The metadata worker connection failed.") from None
            try:
                yield _WorkerSession(connection, deadline)
            finally:
                try:
                    connection.shutdown(socket.SHUT_WR)
                    _read_frame(connection, _MAX_RECEIPT, deadline, lambda: None)
                except (OSError, MetadataError):
                    # Publication is decided independently by the local atomic rename.
                    pass


def _receipt(response: dict[str, object]) -> MetadataReceipt:
    results = []
    for key in ("verified", "omitted_by_policy", "unsupported"):
        value = response.get(key)
        if not isinstance(value, dict) or any(
            not isinstance(name, str) or type(count) is not int or count < 0
            for name, count in value.items()
        ):
            raise MetadataError("The metadata worker returned an invalid receipt.")
        results.append(value)
    flags = response.get("capabilities")
    allocated = response.get("allocated_bytes")
    if (
        not isinstance(flags, dict)
        or set(flags)
        != {
            "nosuid",
            "selinux_active",
            "user_xattrs",
            "posix_acls",
            "file_capabilities",
        }
        or any(type(flags[name]) is not bool for name in ("nosuid", "selinux_active"))
        or any(
            flags[name] not in ("detected", "unsupported", "unverified")
            for name in ("user_xattrs", "posix_acls", "file_capabilities")
        )
        or type(allocated) is not int
        or allocated < 0
    ):
        raise MetadataError("The metadata worker returned an invalid receipt.")
    return MetadataReceipt(results[0], results[1], results[2], flags, allocated)


def _request(
    record: object,
    policy: MetadataPolicy,
    index_sha256: str,
) -> tuple[str, tuple[MetadataNode, ...]]:
    if (
        not isinstance(record, dict)
        or set(record) != {"version", "job", "index_sha256", "policy", "nodes"}
        or type(record["version"]) is not int
        or record["version"] != 1
        or record["index_sha256"] != index_sha256
        or MetadataPolicy.from_dict(record["policy"]) != policy
    ):
        raise MetadataError(
            "The metadata request differs from the operator authorization."
        )
    job, rows = record["job"], record["nodes"]
    if (
        not isinstance(job, str)
        or not job.startswith("job-")
        or not _is_id(job[4:])
        or not isinstance(rows, list)
    ):
        raise MetadataError("The metadata request has no valid staging job.")
    return job, tuple(MetadataNode.decode(row) for row in rows)


def _audit(event: str, count: int = 0) -> None:
    print(
        json.dumps({"metadata_event": event, "verified_operations": count}),
        file=sys.stderr,
        flush=True,
    )


@contextmanager
def _cleanup_lock(registry: int, timeout: float) -> Iterator[None]:
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(registry, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise MetadataError(
                    "The worker could not safely acquire the cleanup lock."
                ) from None
            time.sleep(0.05)
    try:
        yield
    finally:
        fcntl.flock(registry, fcntl.LOCK_UN)


def _serve_request(
    connection: socket.socket,
    registry: int,
    name: str,
    nodes: tuple[MetadataNode, ...],
    policy: MetadataPolicy,
    current: tuple[int, int],
    timeout: float,
) -> None:
    with _directory(name, registry) as job:
        state = os.fstat(job)
        if (
            state.st_uid != current[0]
            or stat.S_IMODE(state.st_mode) != 0o700
            or _mount_id(job) != _mount_id(registry)
            or _job_layout(registry, job, owner=current[0])
            is not StagingLayout.EXTRACTION
        ):
            raise MetadataError("The worker requires an owned extraction job.")
        try:
            fcntl.flock(job, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise MetadataError(
                "The recovery job is not locked by an active recovery process."
            )
        with _directory("payload", job) as root:
            tree = _Tree(nodes, _mount_id(job))

            def guard() -> None:
                tree.binding(registry, name, job)
                tree.binding(job, "payload", root)
                if select.select([connection], [], [], 0)[0]:
                    raise MetadataError(
                        "The metadata transaction was cancelled or sent unexpected data."
                    )

            # No privileged mutation or cleanup until the whole staging tree is admitted.
            tree.walk(root, lambda fd, node: None, owner=current[0], guard=guard)
            try:
                receipt = _run_plan(root, tree, policy, current, guard, privileged=True)
                _audit("verified", sum(receipt.verified.values()))
                _send(
                    connection,
                    {"status": "verified", **receipt.to_dict()},
                    _MAX_RECEIPT,
                )
                if connection.recv(1):
                    raise MetadataError(
                        "The metadata transaction sent unexpected data."
                    )
            except (ArchiveError, OSError) as error:
                reason = (
                    "unavailable"
                    if isinstance(error, MetadataUnavailable)
                    else "failed"
                )
                try:
                    _send(
                        connection, {"status": "failed", "reason": reason}, _MAX_RECEIPT
                    )
                except OSError:
                    pass
                raise
            finally:
                with _cleanup_lock(registry, timeout):
                    try:
                        tree.binding(registry, name, job)
                        tree.binding(job, "payload", root)
                    except FileNotFoundError:
                        # When the payload was renamed away, publication owns the result.
                        _audit("payload_left_job")
                    else:

                        def check_binding() -> None:
                            tree.binding(registry, name, job)
                            tree.binding(job, "payload", root)

                        tree.walk(
                            root, lambda fd, node: None, owner=None, guard=check_binding
                        )
                        tree.walk(
                            root,
                            lambda fd, node: None,
                            owner=None,
                            guard=check_binding,
                            delete=True,
                        )
                        check_binding()
                        os.rmdir("payload", dir_fd=job)
                        os.fsync(job)
                        _audit("cleanup_complete")
                try:
                    _send(connection, {"status": "closed"}, _MAX_RECEIPT)
                except OSError:
                    pass


def serve_once(
    endpoint: Path,
    staging: Path,
    policy: MetadataPolicy,
    index_sha256: str,
    client_uid: int,
    client_gid: int,
    timeout: float = 120,
) -> None:
    """Serve one approved recovery session. The launcher controls privileges and scope."""
    client = numeric_id(client_uid), numeric_id(client_gid)
    if (
        not client_uid
        or not re.fullmatch(r"[0-9a-f]{64}", index_sha256)
        or not 0 < timeout <= 1800
    ):
        raise MetadataError(
            "A non-root client, signed index digest and bounded worker timeout are required."
        )
    _require_capabilities(policy)
    with _directory(endpoint.parent) as control, _directory(staging) as base:
        state = os.fstat(control)
        if state.st_uid != os.geteuid() or state.st_mode & 0o022:
            raise MetadataError(
                "The worker socket must reside in a launcher-owned control directory."
            )
        address = str(_fd_path(control) / endpoint.name)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.settimeout(timeout)
            listener.bind(address)
            sock_stat = os.stat(endpoint.name, dir_fd=control, follow_symlinks=False)
            try:
                os.chown(endpoint.name, *client, dir_fd=control, follow_symlinks=False)
                os.chmod(endpoint.name, 0o600, dir_fd=control)
                listener.listen(1)
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(timeout)
                    if _peer(connection) != client:
                        raise MetadataError(
                            "The metadata worker connection is unauthorized."
                        )
                    request = _read_frame(
                        connection,
                        _MAX_REQUEST,
                        time.monotonic() + timeout,
                        lambda: None,
                    )
                    name, nodes = _request(request, policy, index_sha256)
                    with _directory(".telega-staging", base) as registry:
                        registry_state = os.fstat(registry)
                        if (
                            registry_state.st_uid != client_uid
                            or stat.S_IMODE(registry_state.st_mode) != 0o700
                            or _mount_id(registry) != _mount_id(base)
                            or not _has_marker(
                                registry,
                                ".owner",
                                _marker(registry, registry),
                                owner=client_uid,
                            )
                        ):
                            raise MetadataError(
                                "The worker requires an owned staging registry."
                            )
                        _serve_request(
                            connection, registry, name, nodes, policy, client, timeout
                        )
            finally:
                if os.path.samestat(
                    sock_stat,
                    os.stat(endpoint.name, dir_fd=control, follow_symlinks=False),
                ):
                    os.unlink(endpoint.name, dir_fd=control)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--staging", required=True, type=Path)
    parser.add_argument("--client-uid", required=True, type=int)
    parser.add_argument("--client-gid", required=True, type=int)
    parser.add_argument("--index-sha256", required=True)
    parser.add_argument("--timeout", type=float, default=120)
    args = parser.parse_args()
    try:
        with open(0, "rb", closefd=False) as authorization:
            data = authorization.read(65_537)
        if len(data) > 65_536:
            raise MetadataError(
                "The metadata worker authorization exceeds its size limit."
            )
        policy = MetadataPolicy.from_dict(json.loads(data, object_pairs_hook=_unique))
        serve_once(
            args.socket,
            args.staging,
            policy,
            args.index_sha256,
            args.client_uid,
            args.client_gid,
            args.timeout,
        )
    except (ArchiveError, OSError, ValueError, RecursionError) as error:
        _audit("unavailable" if isinstance(error, MetadataUnavailable) else "refused")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
