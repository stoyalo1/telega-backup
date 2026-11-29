"""Plan and publish extracted version 1 snapshots from authenticated providers."""

import json
import os
import stat
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from .archive import _open_directory
from .archive_parts import _regular_file, _same_version
from .encrypted_archive import _decoded_tar
from .errors import ArchiveError
from .local_storage import _require_outside_snapshots
from .manifests import (
    ArchiveId,
    ArchiveIntegrity,
    ComponentDependency,
    ComponentId,
    ConsistencyGroupId,
    SnapshotIdentity,
    SnapshotManifest,
    TransportArchive,
)
from .safe_tar import (
    METADATA_LIMITATIONS,
    ExtractionBudget,
    ExtractionTree,
    _clear_acl,
    _private_subdirectory,
)
from .signatures import _PublicKey
from .snapshot import _decrypt_manifest_with_key, _integrity
from .snapshot_transfer import (
    _archive_chunks,
    _authenticate_envelope,
    _cancel_guard,
    _provider_failures,
)
from .storage import (
    DEFAULT_BUFFER_SIZE,
    StagingLayout,
    StorageManager,
    _capacity,
    _directory,
    _fd_path,
    _mount_id,
    _require_outside_staging,
    check_space,
)
from .storage_provider import (
    AlreadyExists,
    CancellationCheck,
    IntegrityError,
    MetadataObject,
    ObjectId,
    ObjectNotFound,
    ObjectSpec,
    ResourceLimitExceeded,
    SnapshotDownload,
    UnsafeStoragePath,
    metadata_object_id,
)

_PERMISSIONS = (
    "Read trusted signing keys, snapshot objects and an owner-only age identity file.",
    "Write and search trusted staging and destination parent directories on the same Linux mount.",
    "Use an unprivileged recovery account and a filesystem supporting atomic no-overwrite rename.",
)


@dataclass(frozen=True, slots=True)
class RecoveryArchive:
    component_id: ComponentId
    archive_id: ArchiveId
    destination: Path
    ciphertext_bytes: int
    estimated_extraction_bytes: int
    part_ids: tuple[ObjectId, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "component_id": str(self.component_id),
            "archive_id": str(self.archive_id),
            "destination": str(self.destination),
            "ciphertext_bytes": self.ciphertext_bytes,
            "estimated_extraction_bytes": self.estimated_extraction_bytes,
            "part_ids": [str(part_id) for part_id in self.part_ids],
        }


@dataclass(frozen=True, slots=True)
class RecoveryPlan:
    identity: SnapshotIdentity
    signing_key_id: str
    requested_component_ids: tuple[ComponentId, ...]
    group_ids: tuple[ConsistencyGroupId, ...]
    component_ids: tuple[ComponentId, ...]
    dependencies: tuple[ComponentDependency, ...]
    archives: tuple[RecoveryArchive, ...]
    required_objects: tuple[ObjectSpec, ...]
    destination: Path
    staging_directory: Path
    existing_destination: bool
    available_bytes: int | None
    reserve_bytes: int | None
    staging_limit_bytes: int | None
    issues: tuple[str, ...]
    warnings: tuple[str, ...]

    @property
    def estimated_download_bytes(self) -> int:
        return sum(item.integrity.size_bytes for item in self.required_objects)

    @property
    def estimated_extraction_bytes(self) -> int:
        return sum(archive.estimated_extraction_bytes for archive in self.archives)

    def to_dict(self) -> dict[str, object]:
        return {
            "plan_version": 1,
            "snapshot": self.identity.to_dict(),
            "signing_key_id": self.signing_key_id,
            "requested_component_ids": [
                str(item) for item in self.requested_component_ids
            ],
            "consistency_group_ids": [str(item) for item in self.group_ids],
            "component_ids": [str(item) for item in self.component_ids],
            "dependencies": [item.to_dict() for item in self.dependencies],
            "archives": [item.to_dict() for item in self.archives],
            "required_objects": [
                {"object_id": str(item.object_id), **item.integrity.to_dict()}
                for item in self.required_objects
            ],
            "estimated_download_bytes": self.estimated_download_bytes,
            "estimated_extraction_bytes": self.estimated_extraction_bytes,
            "destination": str(self.destination),
            "staging_directory": str(self.staging_directory),
            "existing_destination": self.existing_destination,
            "available_bytes": self.available_bytes,
            "reserve_bytes": self.reserve_bytes,
            "staging_limit_bytes": self.staging_limit_bytes,
            "required_permissions": _PERMISSIONS,
            "unsupported_metadata_or_features": METADATA_LIMITATIONS,
            "issues": self.issues,
            "warnings": self.warnings,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)

    def to_text(self) -> str:
        def number(value: int | None) -> str:
            return f"{value:,} bytes" if value is not None else "unknown"

        lines = [
            f"Authenticated snapshot {self.identity.snapshot_id}",
            f"Repository {self.identity.repository_id} on server {self.identity.server_id}",
            f"Signing key {self.signing_key_id}",
            f"Destination {str(self.destination)!r}",
            f"Staging directory {str(self.staging_directory)!r}",
            f"Existing destination {'yes' if self.existing_destination else 'no entry found'}",
            f"Download estimate {number(self.estimated_download_bytes)} across {len(self.required_objects)} logical objects",
            f"Extraction estimate {number(self.estimated_extraction_bytes)} from protected TAR sizes",
            f"Available {number(self.available_bytes)} with reserve {number(self.reserve_bytes)}",
            f"Managed staging limit {number(self.staging_limit_bytes)}",
        ]
        lines.extend(f"Selected component {item}" for item in self.component_ids)
        lines.extend(f"Consistency group {item}" for item in self.group_ids)
        lines.extend(
            f"{item.component_id} requires {item.requires_component_id}"
            for item in self.dependencies
        )
        lines.extend(
            f"Archive {item.archive_id} → {str(item.destination)!r}"
            for item in self.archives
        )
        lines.extend(
            f"Object {item.object_id} ({item.integrity.size_bytes:,} bytes)"
            for item in self.required_objects
        )
        lines.extend(f"Required permission — {item}" for item in _PERMISSIONS)
        lines.extend(f"Metadata limit — {item}" for item in METADATA_LIMITATIONS)
        lines.extend(f"Warning — {item}" for item in self.warnings)
        lines.extend(f"Blocked — {issue}" for issue in self.issues)
        return "\n".join(lines)


@dataclass(frozen=True, slots=True)
class RecoveryResult:
    plan: RecoveryPlan
    paths: tuple[Path, ...]
    metadata_warnings: tuple[str, ...]


def plan_recovery(
    reader: SnapshotDownload,
    output: Path,
    *,
    expected_identity: SnapshotIdentity,
    trusted_keys: Iterable[Path | _PublicKey],
    identity_file: Path,
    component_ids: Iterable[ComponentId] | None = None,
    group_ids: Iterable[ConsistencyGroupId] | None = None,
    storage: StorageManager | None = None,
    cancelled: CancellationCheck | None = None,
) -> RecoveryPlan:
    """Authenticate protected metadata and preview extraction without touching its destination."""
    with _provider_failures(), _identity(identity_file) as key:
        plan, _, _ = _prepare(
            reader,
            output,
            expected_identity,
            trusted_keys,
            key,
            component_ids,
            group_ids,
            storage or StorageManager(),
            cancelled,
        )
        return plan


def restore_snapshot(
    reader: SnapshotDownload,
    output: Path,
    *,
    expected_identity: SnapshotIdentity,
    trusted_keys: Iterable[Path | _PublicKey],
    identity_file: Path,
    component_ids: Iterable[ComponentId] | None = None,
    group_ids: Iterable[ConsistencyGroupId] | None = None,
    storage: StorageManager | None = None,
    cancelled: CancellationCheck | None = None,
) -> RecoveryResult:
    """Authenticate afresh, extract to isolated staging and publish a new tree."""
    manager = storage or StorageManager()
    guard = _cancel_guard(cancelled)
    with _provider_failures(), _identity(identity_file) as key:
        original = os.fstat(key.fileno())
        plan, archives, check_location = _prepare(
            reader,
            output,
            expected_identity,
            trusted_keys,
            key,
            component_ids,
            group_ids,
            manager,
            cancelled,
        )
        if plan.existing_destination:
            raise AlreadyExists("The restoration destination already exists.")
        if plan.issues:
            raise UnsafeStoragePath(plan.issues[0])
        if (
            plan.available_bytes is not None
            and plan.reserve_bytes is not None
            and plan.available_bytes <= plan.reserve_bytes
        ):
            raise ResourceLimitExceeded(
                "The restoration filesystem has no capacity above its reserve."
            )
        with manager.job(
            plan.destination,
            layout=StagingLayout.EXTRACTION,
            check_location=check_location,
        ) as job:
            job.path.mkdir(mode=0o700)
            with _open_directory(job.path) as root:
                _clear_acl(root)
                os.fchmod(root, 0o700)
                expected: dict[str, set[str]] = defaultdict(set)
                trees: list[tuple[str, str, ExtractionTree]] = []
                budget = ExtractionBudget()
                for archive, payload in archives:
                    component, name = str(archive.component_id), str(archive.archive_id)
                    if component not in expected:
                        _private_subdirectory(root, component)
                    expected[component].add(name)
                    job.preflight()
                    with _directory(component, root) as component_fd:
                        _private_subdirectory(component_fd, name)
                        with (
                            _directory(name, component_fd) as archive_fd,
                            closing(_archive_chunks(reader, archive)) as encrypted,
                            closing(
                                _decoded_tar(
                                    encrypted,
                                    key.fileno(),
                                    payload,
                                    min(job.policy.buffer_size, DEFAULT_BUFFER_SIZE),
                                    guard,
                                )
                            ) as blocks,
                        ):
                            tree = ExtractionTree(archive_fd, budget)
                            tree.extract(blocks, archive_fd, job, guard)
                            tree.prepare_directories(archive_fd, job, guard)
                    trees.append((component, name, tree))

                def ready() -> None:
                    guard()
                    check_location(job.destination_fd, job.staging_fd, None)
                    if not _same_version(original, os.fstat(key.fileno())):
                        raise IntegrityError(
                            "The recovery identity changed during extraction."
                        )
                    if set(os.listdir(root)) != expected.keys():
                        raise IntegrityError(
                            "The recovery output container was substituted."
                        )
                    for component, names in expected.items():
                        with _directory(component, root) as fd:
                            if set(os.listdir(fd)) != names:
                                raise IntegrityError(
                                    "A recovery component container was substituted."
                                )
                    for component, name, tree in trees:
                        with (
                            _directory(component, root) as fd,
                            _directory(name, fd) as archive_fd,
                        ):
                            tree.validate(archive_fd, guard)
                    for component, name, tree in trees:
                        with (
                            _directory(component, root) as fd,
                            _directory(name, fd) as archive_fd,
                        ):
                            tree.finish_directories(archive_fd, guard)
                            os.fsync(fd)
                    with _open_directory(job.path) as current:
                        if not os.path.samestat(
                            os.fstat(root), os.fstat(current)
                        ) or _mount_id(current) != _mount_id(root):
                            raise IntegrityError(
                                "The staged recovery root was substituted."
                            )
                    os.fsync(root)
                    check_space(root, minimum=manager.policy.minimum_free_bytes)
                    guard()

                job.publish(ready)
    return RecoveryResult(
        plan,
        tuple(archive.destination for archive in plan.archives),
        tuple(sorted({warning for _, _, tree in trees for warning in tree.warnings})),
    )


@contextmanager
def _identity(path: Path) -> Iterator[BinaryIO]:
    with _regular_file(path, "recovery identity") as key:
        mode = os.fstat(key.fileno())
        if mode.st_uid != os.geteuid() or stat.S_IMODE(mode.st_mode) & 0o077:
            raise UnsafeStoragePath(
                "Use an owner-only regular age recovery identity file."
            )
        yield key


type _LocationCheck = Callable[[int, int, int | None], None]


def _prepare(
    reader: SnapshotDownload,
    output: Path,
    identity: SnapshotIdentity,
    keys: Iterable[Path | _PublicKey],
    key: BinaryIO,
    component_ids: Iterable[ComponentId] | None,
    group_ids: Iterable[ConsistencyGroupId] | None,
    storage: StorageManager,
    cancelled: CancellationCheck | None,
) -> tuple[
    RecoveryPlan, tuple[tuple[TransportArchive, ArchiveIntegrity], ...], _LocationCheck
]:
    if not isinstance(identity, SnapshotIdentity):
        raise IntegrityError("Supply an independently selected snapshot identity.")
    guard = _cancel_guard(cancelled)
    envelope = reader.envelope
    index = _authenticate_envelope(envelope, identity, keys, cancelled)
    if reader.index != index or index.signing_key_id is None:
        raise IntegrityError(
            "The provider index differs from the authenticated envelope."
        )
    manifest = _decrypt_manifest_with_key(
        envelope.encrypted_manifest, key.fileno(), guard
    )
    index.validate_against(manifest)

    groups = {
        group.group_id: group.component_ids for group in manifest.consistency_groups
    }
    requested = tuple(component_ids) if component_ids is not None else ()
    selected_groups = tuple(group_ids) if group_ids is not None else ()
    if any(group not in groups for group in selected_groups):
        raise ObjectNotFound(
            "A selected consistency group is absent from the snapshot."
        )
    components = {item.component_id: item for item in manifest.components}
    selected = set(requested)
    for group in selected_groups:
        selected.update(groups[group])
    if component_ids is None and group_ids is None:
        selected.update(components)
    if not selected or not selected.issubset(components):
        raise ObjectNotFound(
            "Select existing components or consistency groups from the snapshot."
        )
    required: dict[ComponentId, list[ComponentId]] = defaultdict(list)
    for dependency in manifest.dependencies:
        required[dependency.component_id].append(dependency.requires_component_id)
    pending = list(selected)
    while pending:
        for dependency_id in required[pending.pop()]:
            if dependency_id not in selected:
                selected.add(dependency_id)
                pending.append(dependency_id)
    selected_order = tuple(item for item in components if item in selected)
    payloads = {
        archive.archive_id: archive.payload
        for item in selected_order
        for archive in components[item].archives
    }
    archives = tuple(
        (archive, payloads[archive.archive_id])
        for archive in index.archives
        if archive.archive_id in payloads
    )

    destination = _absolute(output)
    staging = _absolute(storage.policy.staging_directory or destination.parent)
    check_location = _location_check(reader, manifest)
    existing, available, reserve, issues = _probe(
        destination, staging, storage, check_location
    )
    planned = tuple(
        RecoveryArchive(
            archive.component_id,
            archive.archive_id,
            destination / str(archive.component_id) / str(archive.archive_id),
            archive.ciphertext.size_bytes,
            payload.size_bytes,
            tuple(ObjectId(part.part_id) for part in archive.parts),
        )
        for archive, payload in archives
    )
    objects = [
        ObjectSpec(metadata_object_id(identity, kind), _integrity(data))
        for kind, data in (
            (MetadataObject.INDEX, envelope.index),
            (MetadataObject.SIGNATURE, envelope.signature),
            (MetadataObject.MANIFEST, envelope.encrypted_manifest),
        )
    ]
    objects.extend(
        ObjectSpec(ObjectId(part.part_id), part.integrity)
        for archive, _ in archives
        for part in archive.parts
    )
    reported = reader.objects
    inventory = {item.object_id: item for item in reported}
    if len(reported) != len(inventory) or any(
        inventory.get(item.object_id) != item for item in objects
    ):
        raise IntegrityError(
            "Provider objects differ from the required signed inventory."
        )
    warnings = [
        "Version 1 estimates use the protected TAR byte counts. Sparse logical sizes and filesystem allocation may differ."
    ]
    if any(
        selected.intersection(members) and not selected.issuperset(members)
        for members in groups.values()
    ):
        warnings.append("The selection includes only part of a consistency group.")
    if (
        available is not None
        and reserve is not None
        and sum(archive.estimated_extraction_bytes for archive in planned)
        > max(0, available - reserve)
    ):
        warnings.append(
            "The extraction estimate exceeds available bytes above the reserve."
        )
    limit = storage.policy.maximum_staging_bytes
    if (
        limit is not None
        and sum(archive.estimated_extraction_bytes for archive in planned) > limit
    ):
        warnings.append("The extraction estimate exceeds the configured staging limit.")
    plan = RecoveryPlan(
        identity,
        index.signing_key_id,
        requested,
        selected_groups,
        selected_order,
        tuple(item for item in manifest.dependencies if item.component_id in selected),
        planned,
        tuple(objects),
        destination,
        staging,
        existing,
        available,
        reserve,
        limit,
        issues,
        tuple(warnings),
    )
    return plan, archives, check_location


def _absolute(path: Path) -> Path:
    if ".." in path.parts or "\0" in str(path):
        raise UnsafeStoragePath(
            "Use an explicit restoration path without parent traversal."
        )
    return path.absolute()


def _location_check(
    reader: SnapshotDownload, manifest: SnapshotManifest
) -> _LocationCheck:
    # Recorded source paths are data. Never open them on the recovery host.
    sources = tuple(Path(component.source.path) for component in manifest.components)
    absolute_sources = tuple(
        path for path in sources if path.is_absolute() and ".." not in path.parts
    )

    def check(destination: int, staging: int, registry: int | None) -> None:
        _require_outside_snapshots(destination, staging)
        for descriptor in (destination, staging):
            path = Path(os.readlink(_fd_path(descriptor)))
            if any(path.is_relative_to(source) for source in absolute_sources):
                raise UnsafeStoragePath(
                    "Recovery must use a location outside the recorded source trees."
                )
            mode = os.fstat(descriptor)
            if mode.st_uid != os.geteuid() or mode.st_mode & 0o022:
                raise UnsafeStoragePath(
                    "Recovery requires trusted owner-controlled destination and staging parents."
                )
        provider_check = getattr(reader, "check_recovery_location", None)
        if provider_check is not None:
            provider_check(destination, staging, registry)

    return check


def _probe(
    destination: Path,
    staging: Path,
    storage: StorageManager,
    check: _LocationCheck,
) -> tuple[bool, int | None, int | None, tuple[str, ...]]:
    issues = []
    available = reserve = None
    existing = False
    if not destination.name:
        return (
            True,
            None,
            None,
            ("Select a new directory below an existing restoration parent.",),
        )
    try:
        with _directory(destination.parent) as parent:
            try:
                os.stat(destination.name, dir_fd=parent, follow_symlinks=False)
                existing = True
                issues.append("The restoration destination already exists.")
            except FileNotFoundError:
                pass
            with _directory(staging) as base:
                available, reserve = _capacity(base, storage.policy.minimum_free_bytes)
                _require_outside_staging(parent, base)
                check(parent, base, None)
                if _mount_id(parent) != _mount_id(base):
                    issues.append("Staging and restoration must share one Linux mount.")
                if any(
                    os.fstatvfs(fd).f_flag & os.ST_RDONLY
                    or not os.access(
                        ".",
                        os.W_OK | os.X_OK,
                        dir_fd=fd,
                        effective_ids=True,
                    )
                    for fd in (parent, base)
                ):
                    issues.append(
                        "Staging and restoration parents must be writable and searchable."
                    )
    except OSError:
        issues.append(
            "An existing, accessible directory without symlinks is required for staging and restoration."
        )
    except ArchiveError as error:
        issues.append(str(error))
    return existing, available, reserve, tuple(issues)
