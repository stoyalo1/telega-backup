"""Policy and Linux metadata codecs for authenticated recovery."""

import errno
import os
import re
import stat
import struct
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Self

from .storage_provider import IntegrityError

ACCESS_ACL = b"system.posix_acl_access"
DEFAULT_ACL = b"system.posix_acl_default"
FILE_CAPS = b"security.capability"
SELINUX = b"security.selinux"
_ACL_NAMES = {"user": (1, 2), "group": (4, 8), "mask": (16, 0), "other": (32, 0)}
_NO_ID = 2**32 - 1
MAX_XATTR = 65536
CHOWN, DAC_OVERRIDE, FOWNER, FSETID, SETFCAP = 0, 1, 3, 4, 31


class MetadataError(IntegrityError):
    """Requested metadata failed policy, capability or readback validation."""


class MetadataUnavailable(MetadataError):
    """The environment cannot apply requested filesystem metadata."""


class OwnershipMode(StrEnum):
    CURRENT = "current"
    EXACT = "exact"
    REMAP = "remap"


def numeric_id(value: object) -> int:
    if type(value) is not int or not 0 <= value < _NO_ID:
        raise MetadataError("A filesystem identity is outside the Linux ID range.")
    return value


@dataclass(frozen=True, slots=True)
class MetadataPolicy:
    ownership: OwnershipMode = OwnershipMode.CURRENT
    uid_map: tuple[tuple[int, int], ...] = ()
    gid_map: tuple[tuple[int, int], ...] = ()
    acls: bool = False
    user_xattrs: bool = True
    special_bits: int = 0
    file_capabilities: tuple[int, ...] = ()
    selinux_labels: tuple[str, ...] = field(default=(), repr=False)
    require_complete: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.ownership, OwnershipMode) or any(
            type(option) is not bool
            for option in (self.acls, self.user_xattrs, self.require_complete)
        ):
            raise MetadataError("Invalid filesystem metadata policy.")
        if type(self.special_bits) is not int or self.special_bits & ~0o7000:
            raise MetadataError("The special mode policy contains unsupported bits.")
        for mapping in (self.uid_map, self.gid_map):
            if type(mapping) is not tuple or (
                mapping and self.ownership is not OwnershipMode.REMAP
            ):
                raise MetadataError(
                    "Numeric mappings require the remap ownership mode."
                )
            if any(type(pair) is not tuple or len(pair) != 2 for pair in mapping):
                raise MetadataError(
                    "A numeric mapping must contain source and target IDs."
                )
            keys = [numeric_id(source) for source, _ in mapping]
            if len(set(keys)) != len(keys):
                raise MetadataError("A numeric mapping repeats a source ID.")
            for _, target in mapping:
                numeric_id(target)
        if (
            type(self.file_capabilities) is not tuple
            or any(
                type(cap) is not int or not 0 <= cap <= 63
                for cap in self.file_capabilities
            )
            or len(set(self.file_capabilities)) != len(self.file_capabilities)
        ):
            raise MetadataError("Invalid file capability allowlist.")
        if (
            type(self.selinux_labels) is not tuple
            or any(
                not isinstance(label, str) or not _valid_label(label)
                for label in self.selinux_labels
            )
            or len(set(self.selinux_labels)) != len(self.selinux_labels)
        ):
            raise MetadataError("Invalid SELinux label allowlist.")

    @property
    def requires_worker(self) -> bool:
        return (
            self.ownership is not OwnershipMode.CURRENT
            or bool(self.special_bits & 0o6000)
            or bool(self.file_capabilities or self.selinux_labels)
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "ownership": self.ownership.value,
            "uid_map": self.uid_map,
            "gid_map": self.gid_map,
            "acls": self.acls,
            "user_xattrs": self.user_xattrs,
            "special_bits": self.special_bits,
            "file_capabilities": self.file_capabilities,
            "selinux_labels": self.selinux_labels,
            "require_complete": self.require_complete,
        }

    @classmethod
    def from_dict(cls, record: object) -> Self:
        if not isinstance(record, dict) or set(record) != set(cls().to_dict()):
            raise MetadataError("A complete structured metadata policy is required.")
        try:
            return cls(
                OwnershipMode(record["ownership"]),
                tuple(tuple(pair) for pair in record["uid_map"]),
                tuple(tuple(pair) for pair in record["gid_map"]),
                record["acls"],
                record["user_xattrs"],
                record["special_bits"],
                tuple(record["file_capabilities"]),
                tuple(record["selinux_labels"]),
                record["require_complete"],
            )
        except (TypeError, ValueError):
            raise MetadataError("Invalid filesystem metadata policy.") from None

    def owner(self, uid: int, gid: int, current: tuple[int, int]) -> tuple[int, int]:
        if self.ownership is OwnershipMode.CURRENT:
            return current
        if self.ownership is OwnershipMode.EXACT:
            return uid, gid
        return self.map_id(uid, user=True), self.map_id(gid, user=False)

    def map_id(self, value: int, *, user: bool) -> int:
        if self.ownership is not OwnershipMode.REMAP:
            return value
        for source, target in self.uid_map if user else self.gid_map:
            if value == source:
                return target
        raise MetadataError(
            "An archived owner or ACL principal has no numeric mapping."
        )


@dataclass(frozen=True, slots=True)
class ArchivedMetadata:
    uid: int
    gid: int
    mode: int
    mtime_ns: int
    xattrs: tuple[tuple[bytes, bytes], ...] = field(default=(), repr=False)
    acl_text: tuple[tuple[bytes, bytes], ...] = field(default=(), repr=False)
    unsupported: int = 0

    def __post_init__(self) -> None:
        numeric_id(self.uid)
        numeric_id(self.gid)
        if (
            type(self.mode) is not int
            or not 0 <= self.mode <= 0o7777
            or type(self.mtime_ns) is not int
            or not -(2**63) <= self.mtime_ns < 2**63
            or type(self.unsupported) is not int
            or self.unsupported < 0
        ):
            raise MetadataError("Invalid archived filesystem metadata.")
        for attrs in (self.xattrs, self.acl_text):
            names = {name for name, _ in attrs}
            if len(names) != len(attrs) or any(
                not name or len(name) > 255 or b"\0" in name or len(value) > MAX_XATTR
                for name, value in attrs
            ):
                raise MetadataError("Invalid or duplicate archived extended metadata.")
        if any(name not in (ACCESS_ACL, DEFAULT_ACL) for name, _ in self.acl_text):
            raise MetadataError("Invalid archived ACL type.")


@dataclass(frozen=True, slots=True)
class PlannedMetadata:
    uid: int
    gid: int
    mode: int
    mtime_ns: int
    xattrs: tuple[tuple[bytes, bytes], ...] = field(repr=False)
    omitted: tuple[str, ...] = ()
    unsupported: tuple[str, ...] = ()
    equivalent_access_acl: bool = False

    def operations(self) -> Iterable[str]:
        yield "ownership"
        yield "mode"
        yield "mtime"
        if self.mode & 0o1000:
            yield "sticky"
        if self.mode & 0o4000:
            yield "setuid"
        if self.mode & 0o2000:
            yield "setgid"
        if self.equivalent_access_acl:
            yield "access_acl"
        for name, _ in self.xattrs:
            yield _feature(name)


def _valid_label(label: str) -> bool:
    return bool(re.fullmatch(r"[!-~]{1,4095}", label) and label.count(":") >= 2)


def _feature(name: bytes) -> str:
    return {
        ACCESS_ACL: "access_acl",
        DEFAULT_ACL: "default_acl",
        FILE_CAPS: "file_capability",
        SELINUX: "selinux_label",
    }.get(name, "user_xattr" if name.startswith(b"user.") else "other_xattr")


_ACL_ENTRY = struct.Struct("<HHI")


def _acl_bytes(entries: dict[tuple[int, int], int]) -> bytes:
    bases = {tag for (tag, identity) in entries if identity == _NO_ID}
    if not {1, 4, 32} <= bases or (len(entries) != len(bases) and 16 not in bases):
        raise MetadataError("The archived ACL is missing a required entry or mask.")
    return b"\x02\x00\x00\x00" + b"".join(
        _ACL_ENTRY.pack(tag, permission, identity)
        for (tag, identity), permission in sorted(entries.items())
    )


def _acl_entries(raw: bytes) -> dict[tuple[int, int], int]:
    if (
        not raw.startswith(b"\x02\x00\x00\x00")
        or (len(raw) - 4) % _ACL_ENTRY.size
        or len(raw) > 4 + 1024 * _ACL_ENTRY.size
    ):
        raise MetadataError("Unsupported binary POSIX ACL encoding.")
    entries: dict[tuple[int, int], int] = {}
    for tag, permission, identity in _ACL_ENTRY.iter_unpack(raw[4:]):
        key = (tag, identity)
        if (
            tag not in (1, 2, 4, 8, 16, 32)
            or (tag in (2, 8)) == (identity == _NO_ID)
            or permission > 7
            or key in entries
        ):
            raise MetadataError("The archived POSIX ACL has an invalid entry.")
        entries[key] = permission
    _acl_bytes(entries)
    return entries


def _text_acl(raw: bytes) -> dict[tuple[int, int], int]:
    entries: dict[tuple[int, int], int] = {}
    for row in re.split(rb"[,\n]", raw.rstrip(b"\n")):
        fields = row.split(b":")
        if len(fields) not in (3, 4):
            raise MetadataError("Invalid GNU PAX POSIX ACL.")
        kind, qualifier, access = fields[:3]
        tags = _ACL_NAMES.get(kind.decode("ascii", errors="replace"))
        if tags is None or not re.fullmatch(rb"[r-][w-][x-]", access):
            raise MetadataError("Invalid GNU PAX POSIX ACL entry.")
        base, named = tags
        identity = _NO_ID
        if qualifier:
            if not named:
                raise MetadataError("A base ACL entry carries an unexpected identity.")
            value = fields[3] if len(fields) == 4 else qualifier
            if not re.fullmatch(rb"[0-9]{1,10}", value):
                raise MetadataError("A named ACL entry has no numeric identity.")
            identity = numeric_id(int(value))
            if qualifier.isdigit() and int(qualifier) != identity:
                raise MetadataError(
                    "A named ACL contains conflicting numeric identities."
                )
        elif len(fields) == 4:
            raise MetadataError("A base ACL entry carries an unexpected identity.")
        key = (base if identity == _NO_ID else named, identity)
        if key in entries or len(entries) >= 1024:
            raise MetadataError("A POSIX ACL is duplicated or exceeds the entry limit.")
        entries[key] = sum(
            bit for bit, letter in zip((4, 2, 1), access, strict=True) if letter != 45
        )
    _acl_bytes(entries)
    return entries


def _plan_acl(
    binary: bytes | None, text: bytes | None, policy: MetadataPolicy
) -> dict[tuple[int, int], int]:
    source = _acl_entries(binary) if binary is not None else {}
    if text is not None:
        alternate = _text_acl(text)
        if binary is not None and alternate != source:
            raise MetadataError("The archived POSIX ACL representations disagree.")
        source = alternate
    mapped = {}
    for (tag, identity), access in source.items():
        if tag in (2, 8):
            identity = policy.map_id(identity, user=tag == 2)
        key = (tag, identity)
        if key in mapped:
            raise MetadataError("Remapping would merge distinct POSIX ACL principals.")
        mapped[key] = access
    return mapped


def _file_caps(raw: bytes, allowed: tuple[int, ...]) -> None:
    if len(raw) != 20:
        raise MetadataError("Only Linux version 2 file capabilities are supported.")
    flags, permitted, inheritable, permitted_high, inheritable_high = struct.unpack(
        "<5I", raw
    )
    requested = (permitted | inheritable) | ((permitted_high | inheritable_high) << 32)
    if flags not in (0x02000000, 0x02000001) or requested & ~sum(
        1 << cap for cap in allowed
    ):
        raise MetadataError("The archive requests an unauthorized file capability.")


def plan_entry(
    source: ArchivedMetadata,
    kind: str,
    policy: MetadataPolicy,
    current: tuple[int, int],
) -> PlannedMetadata:
    uid, gid = policy.owner(source.uid, source.gid, current)
    mode = source.mode & (0o777 | policy.special_bits)
    omitted = [
        feature
        for bit, feature in ((0o1000, "sticky"), (0o4000, "setuid"), (0o2000, "setgid"))
        if source.mode & bit and not mode & bit
    ]
    if (
        policy.ownership is OwnershipMode.CURRENT
        and (source.uid, source.gid) != current
    ):
        omitted.append("archived_owner")
    if (
        (mode & 0o4000 and kind != "file")
        or (mode & 0o2000 and kind == "symlink")
        or (mode & 0o1000 and kind != "directory")
    ):
        raise MetadataError(
            "The archived special mode is unsupported for this entry type."
        )
    if kind == "file" and mode & 0o6000 and (mode & 0o022 or not mode & 0o111):
        raise MetadataError(
            "Privileged file modes require an executable without group or world write access."
        )
    if kind == "symlink":
        mode = 0o777
    attrs = dict(source.xattrs)
    acl_text = dict(source.acl_text)
    unsupported = ["pax_metadata"] * min(source.unsupported, 1024)
    requested = []
    equivalent = False
    for name in sorted(attrs.keys() | acl_text.keys()):
        feature = _feature(name)
        if name in (ACCESS_ACL, DEFAULT_ACL):
            if not policy.acls:
                omitted.append(feature)
            elif kind == "symlink" or (name == DEFAULT_ACL and kind != "directory"):
                raise MetadataError(
                    "A requested POSIX ACL is invalid for this entry type."
                )
            else:
                entries = _plan_acl(attrs.get(name), acl_text.get(name), policy)
                if name == ACCESS_ACL:
                    mask = entries.get((16, _NO_ID))
                    expected = (
                        entries[1, _NO_ID] << 6
                        | (entries[4, _NO_ID] if mask is None else mask) << 3
                        | entries[32, _NO_ID]
                    )
                    if expected != mode & 0o777:
                        raise MetadataError(
                            "The archived access ACL and mode disagree."
                        )
                    if len(entries) == 3:
                        equivalent = True
                        continue
                requested.append((name, _acl_bytes(entries)))
        elif name == FILE_CAPS:
            if not policy.file_capabilities:
                omitted.append(feature)
            elif kind != "file" or not mode & 0o111 or mode & 0o6022:
                raise MetadataError(
                    "File capabilities require a non-set-ID executable without write access for group or other users."
                )
            else:
                _file_caps(attrs[name], policy.file_capabilities)
                requested.append((name, attrs[name]))
        elif name == SELINUX:
            if not policy.selinux_labels:
                omitted.append(feature)
            else:
                value = (
                    attrs[name].removesuffix(b"\0").decode("ascii", errors="replace")
                )
                if value not in policy.selinux_labels:
                    raise MetadataError(
                        "The archive requests an unauthorized SELinux label."
                    )
                if kind == "symlink":
                    raise MetadataError("Symlink security labels are unsupported.")
                requested.append((name, value.encode("ascii") + b"\0"))
        elif feature == "user_xattr":
            if not policy.user_xattrs:
                omitted.append(feature)
            elif kind == "symlink":
                unsupported.append(feature)
            else:
                requested.append((name, attrs[name]))
        else:
            unsupported.append(feature)
    if policy.require_complete and (
        unsupported or any(item != "archived_owner" for item in omitted)
    ):
        raise MetadataError(
            "The archive has metadata outside the required restoration policy."
        )
    return PlannedMetadata(
        uid,
        gid,
        mode,
        source.mtime_ns,
        tuple(requested),
        tuple(omitted),
        tuple(unsupported),
        equivalent,
    )


@dataclass(slots=True)
class MetadataSummary:
    planned: Counter[str] = field(default_factory=Counter)
    omitted: Counter[str] = field(default_factory=Counter)
    unsupported: Counter[str] = field(default_factory=Counter)
    owners: set[tuple[int, int, int, int]] = field(default_factory=set)

    def add(self, source: ArchivedMetadata, target: PlannedMetadata) -> None:
        self.planned.update(target.operations())
        self.omitted.update(target.omitted)
        self.unsupported.update(target.unsupported)
        self.owners.add((source.uid, source.gid, target.uid, target.gid))

    def to_dict(self) -> dict[str, object]:
        return {
            "planned": dict(sorted(self.planned.items())),
            "omitted_by_policy": dict(sorted(self.omitted.items())),
            "unsupported": dict(sorted(self.unsupported.items())),
            "numeric_owners": [
                {
                    "source_uid": uid,
                    "source_gid": gid,
                    "target_uid": target_uid,
                    "target_gid": target_gid,
                }
                for uid, gid, target_uid, target_gid in sorted(self.owners)
            ],
        }


def linux_capabilities() -> frozenset[int]:
    with open("/proc/self/status", encoding="ascii") as status:
        for line in status:
            if line.startswith("CapEff:"):
                mask = int(line.split()[1], 16)
                return frozenset(
                    bit for bit in range(mask.bit_length()) if mask & (1 << bit)
                )
    return frozenset()


def filesystem_metadata_capabilities(fd: int) -> dict[str, str | bool]:
    """Read-only detection. Write support is established by per-inode readback."""
    result: dict[str, str | bool] = {
        "nosuid": bool(os.fstatvfs(fd).f_flag & os.ST_NOSUID),
        "selinux_active": os.path.ismount("/sys/fs/selinux"),
    }
    for key, attribute in (
        ("user_xattrs", b"user.telega-backup-probe"),
        ("posix_acls", DEFAULT_ACL),
        ("file_capabilities", FILE_CAPS),
    ):
        try:
            os.getxattr(fd, attribute)
        except OSError as error:
            if error.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
                result[key] = "unsupported"
            elif error.errno == errno.ENODATA:
                result[key] = "detected"
            else:
                result[key] = "unverified"
        else:
            result[key] = "detected"
    return result


def verify_mode(state: os.stat_result, target: PlannedMetadata) -> None:
    if (state.st_uid, state.st_gid, stat.S_IMODE(state.st_mode), state.st_mtime_ns) != (
        target.uid,
        target.gid,
        target.mode,
        target.mtime_ns,
    ):
        raise MetadataError(
            "Filesystem metadata readback differs from the authorized plan."
        )
