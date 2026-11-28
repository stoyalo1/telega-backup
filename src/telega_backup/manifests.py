"""Version 1 manifests for hybrid component-based snapshots."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from graphlib import CycleError, TopologicalSorter
from typing import Literal, Never, NewType, Self, cast
from uuid import UUID

ARCHIVE_FORMAT_VERSION = 1
MANIFEST_VERSION = 1
type ComponentKind = Literal["application", "system"]
RepositoryId = NewType("RepositoryId", UUID)
ServerId = NewType("ServerId", UUID)
SnapshotId = NewType("SnapshotId", UUID)
ComponentId = NewType("ComponentId", UUID)
ArchiveId = NewType("ArchiveId", UUID)
PartId = NewType("PartId", UUID)
ConsistencyGroupId = NewType("ConsistencyGroupId", UUID)


class ManifestError(ValueError):
    """A manifest does not meet the format's requirements."""


class UnsupportedManifestVersion(ManifestError):
    """A manifest uses an unknown schema or archive format version."""


class BackupState(StrEnum):
    DRAFT = "draft"
    INCOMPLETE = "incomplete"
    COMPLETED = "completed"


@dataclass(frozen=True, slots=True)
class SnapshotIdentity:
    repository_id: RepositoryId
    server_id: ServerId
    snapshot_id: SnapshotId

    def __post_init__(self) -> None:
        _validate_id(self.repository_id, "repository_id")
        _validate_id(self.server_id, "server_id")
        _validate_id(self.snapshot_id, "snapshot_id")
        _unique_ids((self.repository_id, self.server_id, self.snapshot_id), "identity")

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _object(value, "Snapshot identity")
        return cls(
            RepositoryId(_parse_id(fields.get("repository_id"), "repository_id")),
            ServerId(_parse_id(fields.get("server_id"), "server_id")),
            SnapshotId(_parse_id(fields.get("snapshot_id"), "snapshot_id")),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "repository_id": str(self.repository_id),
            "server_id": str(self.server_id),
            "snapshot_id": str(self.snapshot_id),
        }


@dataclass(frozen=True, slots=True)
class BackupTimestamps:
    created_at: datetime
    finished_at: datetime | None = None

    def __post_init__(self) -> None:
        _validate_timestamp(self.created_at, "created_at")
        if self.finished_at is not None:
            _validate_timestamp(self.finished_at, "finished_at")
            if self.finished_at < self.created_at:
                raise ManifestError("finished_at must be at or after created_at.")

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _object(value, "Backup timestamps")
        finished_at = fields.get("finished_at")
        return cls(
            _timestamp(fields.get("created_at"), "created_at"),
            _timestamp(finished_at, "finished_at") if finished_at is not None else None,
        )

    def to_dict(self) -> dict[str, object]:
        fields: dict[str, object] = {"created_at": _format_timestamp(self.created_at)}
        if self.finished_at is not None:
            fields["finished_at"] = _format_timestamp(self.finished_at)
        return fields


@dataclass(frozen=True, slots=True)
class ArchiveIntegrity:
    size_bytes: int
    sha256: str

    def __post_init__(self) -> None:
        _positive_integer(self.size_bytes, "size_bytes")
        if not isinstance(self.sha256, str) or not re.fullmatch(
            r"[0-9a-f]{64}", self.sha256
        ):
            raise ManifestError("sha256 must contain 64 lowercase hexadecimal digits.")

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _object(value, "Integrity information")
        return cls(
            _positive_integer(fields.get("size_bytes"), "size_bytes"),
            _string(fields.get("sha256"), "sha256"),
        )

    def to_dict(self) -> dict[str, object]:
        return {"size_bytes": self.size_bytes, "sha256": self.sha256}


@dataclass(frozen=True, slots=True)
class SourceMetadata:
    """Source information for use only inside the encrypted component."""

    path: str
    label: str | None = None

    def __post_init__(self) -> None:
        _string(self.path, "source.path")
        if self.label is not None:
            _string(self.label, "source.label")

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _object(value, "source")
        label = fields.get("label")
        return cls(
            _string(fields.get("path"), "source.path"),
            _string(label, "source.label") if label is not None else None,
        )

    def to_dict(self) -> dict[str, object]:
        fields: dict[str, object] = {"path": self.path}
        if self.label is not None:
            fields["label"] = self.label
        return fields


@dataclass(frozen=True, slots=True)
class ArchiveMetadata:
    archive_id: ArchiveId
    captured_at: datetime
    payload: ArchiveIntegrity

    def __post_init__(self) -> None:
        _validate_id(self.archive_id, "archive_id")
        _validate_timestamp(self.captured_at, "captured_at")
        if not isinstance(self.payload, ArchiveIntegrity):
            raise ManifestError("An archive requires payload integrity.")

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _object(value, "Archive metadata")
        return cls(
            ArchiveId(_parse_id(fields.get("archive_id"), "archive_id")),
            _timestamp(fields.get("captured_at"), "captured_at"),
            ArchiveIntegrity.from_dict(fields.get("payload")),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "archive_id": str(self.archive_id),
            "captured_at": _format_timestamp(self.captured_at),
            "payload": self.payload.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class ComponentManifest:
    component_id: ComponentId
    component_kind: ComponentKind
    source: SourceMetadata
    archives: tuple[ArchiveMetadata, ...]

    def __post_init__(self) -> None:
        _validate_id(self.component_id, "component_id")
        _component_kind(self.component_kind)
        if not isinstance(self.source, SourceMetadata):
            raise ManifestError("A component requires source metadata.")
        _require_items(self.archives, ArchiveMetadata, "archives")
        _unique_ids((archive.archive_id for archive in self.archives), "archive")

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _object(value, "Component manifest")
        return cls(
            ComponentId(_parse_id(fields.get("component_id"), "component_id")),
            _component_kind(fields.get("component_kind")),
            SourceMetadata.from_dict(fields.get("source")),
            tuple(
                ArchiveMetadata.from_dict(item) for item in _array(fields, "archives")
            ),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "component_id": str(self.component_id),
            "component_kind": self.component_kind,
            "source": self.source.to_dict(),
            "archives": [archive.to_dict() for archive in self.archives],
        }


@dataclass(frozen=True, slots=True)
class ConsistencyGroup:
    group_id: ConsistencyGroupId
    component_ids: tuple[ComponentId, ...]

    def __post_init__(self) -> None:
        _validate_id(self.group_id, "group_id")
        _require_items(self.component_ids, UUID, "component_ids")
        if not self.component_ids:
            raise ManifestError("A consistency group requires at least one component.")
        for component_id in self.component_ids:
            _validate_id(component_id, "component_id")
        _unique_ids(self.component_ids, "group member")

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _object(value, "Consistency group")
        return cls(
            ConsistencyGroupId(_parse_id(fields.get("group_id"), "group_id")),
            tuple(
                ComponentId(_parse_id(item, "component_id"))
                for item in _array(fields, "component_ids")
            ),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "group_id": str(self.group_id),
            "component_ids": [str(component_id) for component_id in self.component_ids],
        }


@dataclass(frozen=True, slots=True)
class ComponentDependency:
    component_id: ComponentId
    requires_component_id: ComponentId

    def __post_init__(self) -> None:
        _validate_id(self.component_id, "component_id")
        _validate_id(self.requires_component_id, "requires_component_id")

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _object(value, "Component dependency")
        return cls(
            ComponentId(_parse_id(fields.get("component_id"), "component_id")),
            ComponentId(
                _parse_id(fields.get("requires_component_id"), "requires_component_id")
            ),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "component_id": str(self.component_id),
            "requires_component_id": str(self.requires_component_id),
        }


@dataclass(frozen=True, slots=True)
class SnapshotManifest:
    """Protected snapshot membership, state and recovery relationships."""

    identity: SnapshotIdentity
    state: BackupState
    timestamps: BackupTimestamps
    components: tuple[ComponentManifest, ...]
    consistency_groups: tuple[ConsistencyGroup, ...] = ()
    dependencies: tuple[ComponentDependency, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.identity, SnapshotIdentity) or not isinstance(
            self.timestamps, BackupTimestamps
        ):
            raise ManifestError("A snapshot requires identity and timestamp models.")
        if not isinstance(self.state, BackupState):
            raise ManifestError("Invalid backup state.")
        _require_items(self.components, ComponentManifest, "components")
        _require_items(self.consistency_groups, ConsistencyGroup, "consistency_groups")
        _require_items(self.dependencies, ComponentDependency, "dependencies")
        finished = self.timestamps.finished_at
        if (self.state is BackupState.DRAFT) != (finished is None):
            raise ManifestError(
                "finished_at must be omitted for drafts and supplied for finished snapshots."
            )
        if self.state is BackupState.COMPLETED and (
            not self.components or any(not item.archives for item in self.components)
        ):
            raise ManifestError(
                "A completed snapshot requires archives for every component."
            )

        component_ids = _unique_ids(
            (item.component_id for item in self.components), "component"
        )
        archives = tuple(
            archive for item in self.components for archive in item.archives
        )
        _unique_ids((archive.archive_id for archive in archives), "archive")
        _unique_ids(
            (group.group_id for group in self.consistency_groups), "consistency group"
        )
        for archive in archives:
            if archive.captured_at < self.timestamps.created_at or (
                finished is not None and archive.captured_at > finished
            ):
                raise ManifestError(
                    "Archive captured_at falls outside the snapshot time range."
                )
        for group in self.consistency_groups:
            if not component_ids.issuperset(group.component_ids):
                raise ManifestError(
                    "A consistency group references an unknown component."
                )
        self._validate_dependencies(component_ids)

    def _validate_dependencies(self, component_ids: set[ComponentId]) -> None:
        if len(set(self.dependencies)) != len(self.dependencies):
            raise ManifestError("Duplicate component dependency.")
        graph: TopologicalSorter[ComponentId] = TopologicalSorter()
        for dependency in self.dependencies:
            if (
                dependency.component_id not in component_ids
                or dependency.requires_component_id not in component_ids
            ):
                raise ManifestError("A dependency references an unknown component.")
            graph.add(dependency.component_id, dependency.requires_component_id)
        try:
            graph.prepare()
        except CycleError as error:
            raise ManifestError("Component dependencies contain a cycle.") from error

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _object(value, "Snapshot manifest")
        identity = _read_header(fields, "snapshot")
        try:
            state = BackupState(_string(fields.get("state"), "state"))
        except ValueError as error:
            raise ManifestError("Invalid backup state.") from error
        return cls(
            identity,
            state,
            BackupTimestamps.from_dict(fields.get("timestamps")),
            tuple(
                ComponentManifest.from_dict(item)
                for item in _array(fields, "components")
            ),
            tuple(
                ConsistencyGroup.from_dict(item)
                for item in _array(fields, "consistency_groups")
            ),
            tuple(
                ComponentDependency.from_dict(item)
                for item in _array(fields, "dependencies")
            ),
        )

    @classmethod
    def from_json(cls, value: str) -> Self:
        return cls.from_dict(_load_json(value))

    def to_dict(self) -> dict[str, object]:
        return {
            **_header("snapshot", self.identity),
            "state": self.state.value,
            "timestamps": self.timestamps.to_dict(),
            "components": [item.to_dict() for item in self.components],
            "consistency_groups": [
                group.to_dict() for group in self.consistency_groups
            ],
            "dependencies": [dependency.to_dict() for dependency in self.dependencies],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    def content_for(self, archive_id: ArchiveId) -> ContentManifest:
        for component in self.components:
            for archive in component.archives:
                if archive.archive_id == archive_id:
                    return ContentManifest(
                        self.identity,
                        component.component_id,
                        component.component_kind,
                        component.source,
                        archive,
                    )
        raise ManifestError("The archive does not belong to this snapshot.")


@dataclass(frozen=True, slots=True)
class ContentManifest:
    """Protected metadata carried inside each independently recoverable archive."""

    identity: SnapshotIdentity
    component_id: ComponentId
    component_kind: ComponentKind
    source: SourceMetadata
    archive: ArchiveMetadata

    def __post_init__(self) -> None:
        _validate_id(self.component_id, "component_id")
        _component_kind(self.component_kind)
        if not (
            isinstance(self.identity, SnapshotIdentity)
            and isinstance(self.source, SourceMetadata)
            and isinstance(self.archive, ArchiveMetadata)
        ):
            raise ManifestError(
                "Archive content requires identity, source and archive metadata."
            )

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _object(value, "Archive content manifest")
        return cls(
            _read_header(fields, "archive-content"),
            ComponentId(_parse_id(fields.get("component_id"), "component_id")),
            _component_kind(fields.get("component_kind")),
            SourceMetadata.from_dict(fields.get("source")),
            ArchiveMetadata.from_dict(fields.get("archive")),
        )

    @classmethod
    def from_json(cls, value: str) -> Self:
        return cls.from_dict(_load_json(value))

    def to_dict(self) -> dict[str, object]:
        return {
            **_header("archive-content", self.identity),
            "component_id": str(self.component_id),
            "component_kind": self.component_kind,
            "source": self.source.to_dict(),
            "archive": self.archive.to_dict(),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)


@dataclass(frozen=True, slots=True)
class TransportPart:
    part_id: PartId
    index: int
    integrity: ArchiveIntegrity

    def __post_init__(self) -> None:
        _validate_id(self.part_id, "part_id")
        _positive_integer(self.index, "Part index")
        if not isinstance(self.integrity, ArchiveIntegrity):
            raise ManifestError("Each part requires integrity information.")

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _object(value, "Transport part")
        return cls(
            PartId(_parse_id(fields.get("part_id"), "part_id")),
            _positive_integer(fields.get("index"), "Part index"),
            ArchiveIntegrity.from_dict(fields),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "part_id": str(self.part_id),
            "index": self.index,
            **self.integrity.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class TransportArchive:
    component_id: ComponentId
    archive_id: ArchiveId
    ciphertext: ArchiveIntegrity
    parts: tuple[TransportPart, ...]

    def __post_init__(self) -> None:
        _validate_id(self.component_id, "component_id")
        _validate_id(self.archive_id, "archive_id")
        if not isinstance(self.ciphertext, ArchiveIntegrity):
            raise ManifestError("A transport archive requires ciphertext integrity.")
        _require_items(self.parts, TransportPart, "parts")
        if not self.parts:
            raise ManifestError("A transport archive requires at least one part.")
        _unique_ids((part.part_id for part in self.parts), "part")
        size = 0
        for index, part in enumerate(self.parts, start=1):
            if part.index != index:
                raise ManifestError(
                    "Parts must be contiguous and ordered from index 1."
                )
            size += part.integrity.size_bytes
        if size != self.ciphertext.size_bytes:
            raise ManifestError("Part sizes must add up to the ciphertext size.")
        if len(self.parts) == 1 and self.parts[0].integrity != self.ciphertext:
            raise ManifestError("A single part must match the ciphertext integrity.")

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _object(value, "Transport archive")
        return cls(
            ComponentId(_parse_id(fields.get("component_id"), "component_id")),
            ArchiveId(_parse_id(fields.get("archive_id"), "archive_id")),
            ArchiveIntegrity.from_dict(fields.get("ciphertext")),
            tuple(TransportPart.from_dict(part) for part in _array(fields, "parts")),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "component_id": str(self.component_id),
            "archive_id": str(self.archive_id),
            "ciphertext": self.ciphertext.to_dict(),
            "parts": [part.to_dict() for part in self.parts],
        }


@dataclass(frozen=True, slots=True)
class TransportIndex:
    """Allowlisted metadata for all ciphertext archives in a snapshot."""

    identity: SnapshotIdentity
    archives: tuple[TransportArchive, ...]
    encrypted_manifest: ArchiveIntegrity | None = None
    signing_key_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.identity, SnapshotIdentity):
            raise ManifestError("A transport index requires a snapshot identity.")
        _require_items(self.archives, TransportArchive, "archives")
        if not self.archives:
            raise ManifestError("A transport index requires at least one archive.")
        _unique_ids((archive.archive_id for archive in self.archives), "archive")
        _unique_ids(
            (part.part_id for archive in self.archives for part in archive.parts),
            "part",
        )
        if self.encrypted_manifest is None and self.signing_key_id is None:
            return
        if not isinstance(self.encrypted_manifest, ArchiveIntegrity) or (
            not isinstance(self.signing_key_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", self.signing_key_id) is None
        ):
            raise ManifestError(
                "A signed index requires encrypted manifest integrity and a signing key ID."
            )

    def validate_against(self, snapshot: SnapshotManifest) -> None:
        """Require exact archive membership for a completed protected snapshot."""
        if self.identity != snapshot.identity:
            raise ManifestError("The transport index references a different snapshot.")
        if snapshot.state is not BackupState.COMPLETED:
            raise ManifestError("The transport index requires a completed snapshot.")
        expected = {
            (component.component_id, archive.archive_id)
            for component in snapshot.components
            for archive in component.archives
        }
        actual = {
            (archive.component_id, archive.archive_id) for archive in self.archives
        }
        if actual != expected:
            raise ManifestError(
                "The transport index does not match the snapshot archives."
            )

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _object(value, "Transport index")
        manifest = fields.get("encrypted_manifest")
        key_id = fields.get("signing_key_id")
        return cls(
            _read_header(fields, "transport-index"),
            tuple(
                TransportArchive.from_dict(item) for item in _array(fields, "archives")
            ),
            ArchiveIntegrity.from_dict(manifest) if manifest is not None else None,
            _string(key_id, "signing_key_id") if key_id is not None else None,
        )

    @classmethod
    def from_json(cls, value: str) -> Self:
        return cls.from_dict(_load_json(value))

    def to_dict(self) -> dict[str, object]:
        fields: dict[str, object] = {
            **_header("transport-index", self.identity),
            "archives": [archive.to_dict() for archive in self.archives],
        }
        if self.encrypted_manifest is not None:
            fields["encrypted_manifest"] = self.encrypted_manifest.to_dict()
            fields["signing_key_id"] = self.signing_key_id
        return fields

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)


def _header(kind: str, identity: SnapshotIdentity) -> dict[str, object]:
    return {
        "manifest_kind": kind,
        "manifest_version": MANIFEST_VERSION,
        "archive_format_version": ARCHIVE_FORMAT_VERSION,
        **identity.to_dict(),
    }


def _read_header(fields: dict[str, object], kind: str) -> SnapshotIdentity:
    for field, supported in (
        ("manifest_version", MANIFEST_VERSION),
        ("archive_format_version", ARCHIVE_FORMAT_VERSION),
    ):
        version = _positive_integer(fields.get(field), field)
        if version != supported:
            raise UnsupportedManifestVersion(f"Unsupported {field} {version}.")
    if fields.get("manifest_kind") != kind:
        raise ManifestError(f"Expected a {kind} manifest.")
    return SnapshotIdentity.from_dict(fields)


def _object(value: object, field: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ManifestError(f"{field} must be a JSON object.")
    return value


def _array(fields: dict[str, object], field: str) -> list[object]:
    value = fields.get(field)
    if not isinstance(value, list):
        raise ManifestError(f"{field} must be a JSON array.")
    return value


def _require_items(value: object, item_type: type[object], field: str) -> None:
    if not isinstance(value, tuple) or any(
        not isinstance(item, item_type) for item in value
    ):
        raise ManifestError(
            f"{field} must contain {item_type.__name__} items in a tuple."
        )


def _unique_ids[T: UUID](ids: Iterable[T], kind: str) -> set[T]:
    seen: set[T] = set()
    for identifier in ids:
        if identifier in seen:
            raise ManifestError(f"Duplicate {kind} ID.")
        seen.add(identifier)
    return seen


def _component_kind(value: object) -> ComponentKind:
    if not isinstance(value, str) or value not in ("application", "system"):
        raise ManifestError("component_kind must be application or system.")
    return cast(ComponentKind, value)


def _positive_integer(value: object, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ManifestError(f"{field} must be a positive integer.")
    return value


def _string(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ManifestError(f"{field} must be a non-empty string without NUL bytes.")
    return value


def _parse_id(value: object, field: str) -> UUID:
    raw = _string(value, field)
    try:
        parsed = UUID(raw)
    except ValueError as error:
        raise ManifestError(f"{field} must be a canonical UUIDv4.") from error
    if raw != str(parsed):
        raise ManifestError(f"{field} must be a canonical UUIDv4.")
    _validate_id(parsed, field)
    return parsed


def _validate_id(value: object, field: str) -> None:
    if not isinstance(value, UUID) or value.version != 4:
        raise ManifestError(f"{field} must be a UUIDv4.")


def _validate_timestamp(value: object, field: str) -> None:
    if not isinstance(value, datetime) or value.utcoffset() != timedelta(0):
        raise ManifestError(f"{field} must be a UTC datetime.")


def _format_timestamp(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def _timestamp(value: object, field: str) -> datetime:
    pattern = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z"
    if isinstance(value, str) and re.fullmatch(pattern, value):
        try:
            return datetime.fromisoformat(value)
        except ValueError as error:
            raise ManifestError(
                f"{field} must contain a valid UTC timestamp."
            ) from error
    raise ManifestError(f"{field} must be an ISO 8601 UTC timestamp ending in Z.")


def _load_json(value: str) -> object:
    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        fields: dict[str, object] = {}
        for name, field in pairs:
            if name in fields:
                raise ManifestError(f"Duplicate JSON key {name!r}.")
            fields[name] = field
        return fields

    def invalid_constant(value: str) -> Never:
        raise ManifestError(f"Invalid JSON constant {value}.")

    try:
        return json.loads(
            value, object_pairs_hook=unique_object, parse_constant=invalid_constant
        )
    except ManifestError:
        raise
    except (ValueError, RecursionError) as error:
        raise ManifestError("Invalid manifest JSON.") from error
