"""Plan and publish extracted version 1 snapshots from authenticated providers."""

from __future__ import annotations

import json
import os
import stat
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import BinaryIO

from .archive import _open_directory
from .archive_parts import _regular_file, _same_version
from .archive_selection import (
    ArchiveContents,
    ArchiveSelection,
    ArchiveSelectionPreview,
    _resolve,
)
from .encrypted_archive import _decoded_tar
from .errors import ArchiveError, PublicationUncertain
from .filesystem_metadata import (
    MetadataError,
    MetadataPolicy,
    MetadataSummary,
    filesystem_metadata_capabilities,
    plan_entry,
)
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
    TransportIndex,
)
from .metadata_worker import MetadataNode, MetadataReceipt, MetadataWorker, apply_local
from .safe_tar import (
    METADATA_LIMITATIONS,
    ArchiveEntryKind,
    ExtractionBudget,
    ExtractionTree,
    _clear_acl,
    _private_subdirectory,
    _scan_tar,
    _TarInput,
    _TarMember,
)
from .signatures import _PublicKey
from .snapshot import _decrypt_manifest_with_key, _integrity
from .snapshot_transfer import (
    _archive_chunks,
    _authenticate_envelope,
    _cancel_guard,
    _emit,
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
    ProgressCallback,
    ResourceLimitExceeded,
    SnapshotDownload,
    SnapshotEnvelope,
    TransferCancelled,
    TransferProgress,
    TransferState,
    UnsafeStoragePath,
    metadata_object_id,
)

_PERMISSIONS = (
    "Read trusted signing keys, snapshot objects and an owner-only age identity file.",
    "Write and search trusted staging and destination parent directories on the same Linux mount.",
    "Use an unprivileged recovery account and a filesystem supporting atomic no-overwrite rename.",
)
_POLICY_LIMITATIONS = (
    "Unsupported xattr namespaces and inode features are recorded separately from applied metadata.",
    "SELinux requires an active compatible destination policy. File capabilities require Linux version 2 encoding.",
    *METADATA_LIMITATIONS[-2:],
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
    archive_selections: tuple[ArchiveSelectionPreview, ...] = ()
    signed_index_sha256: str = ""
    metadata_preview: MetadataPreview | None = None

    @property
    def estimated_download_bytes(self) -> int:
        return sum(item.integrity.size_bytes for item in self.required_objects)

    @property
    def estimated_extraction_bytes(self) -> int:
        return sum(archive.estimated_extraction_bytes for archive in self.archives)

    @property
    def estimated_ciphertext_bytes(self) -> int:
        return sum(archive.ciphertext_bytes for archive in self.archives)

    @property
    def selected_logical_bytes(self) -> int | None:
        if not self.archive_selections:
            return None
        return sum(
            selection.selected_logical_bytes for selection in self.archive_selections
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "plan_version": 1,
            "snapshot": self.identity.to_dict(),
            "signing_key_id": self.signing_key_id,
            "signed_index_sha256": self.signed_index_sha256,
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
            "estimated_ciphertext_bytes": self.estimated_ciphertext_bytes,
            "estimated_extraction_bytes": self.estimated_extraction_bytes,
            "selected_logical_bytes": self.selected_logical_bytes,
            "archive_selections": [item.to_dict() for item in self.archive_selections],
            "destination": str(self.destination),
            "staging_directory": str(self.staging_directory),
            "existing_destination": self.existing_destination,
            "available_bytes": self.available_bytes,
            "reserve_bytes": self.reserve_bytes,
            "staging_limit_bytes": self.staging_limit_bytes,
            "required_permissions": _PERMISSIONS,
            "unsupported_metadata_or_features": self.metadata_limitations,
            "metadata": self.metadata_preview.to_dict()
            if self.metadata_preview
            else None,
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
            f"Extraction estimate {number(self.estimated_extraction_bytes)}",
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
        for selection in self.archive_selections:
            lines.append(
                f"Archive {selection.archive_id} selected logical size {number(selection.selected_logical_bytes)}"
            )
            lines.extend(
                f"Selected path {path!r}" for path in selection.requested_paths
            )
            lines.extend(
                f"Restored member {path!r}" for path in selection.included_paths
            )
            lines.extend(
                f"Required hard-link target {path!r}"
                for path in selection.hardlink_dependencies
            )
        lines.extend(
            f"Object {item.object_id} ({item.integrity.size_bytes:,} bytes)"
            for item in self.required_objects
        )
        lines.extend(f"Required permission — {item}" for item in _PERMISSIONS)
        lines.extend(f"Metadata limit — {item}" for item in self.metadata_limitations)
        if self.metadata_preview:
            lines.extend(self.metadata_preview.to_lines())
        lines.extend(f"Warning — {item}" for item in self.warnings)
        lines.extend(f"Blocked — {issue}" for issue in self.issues)
        return "\n".join(lines)

    @property
    def metadata_limitations(self) -> tuple[str, ...]:
        return _POLICY_LIMITATIONS if self.metadata_preview else METADATA_LIMITATIONS


@dataclass(frozen=True, slots=True)
class MetadataPreview:
    ownership: str
    worker_required: bool
    summary: MetadataSummary
    filesystem: dict[str, str | bool]

    def to_dict(self) -> dict[str, object]:
        return {
            "ownership_mode": self.ownership,
            "worker_required": self.worker_required,
            "destination_detection": self.filesystem,
            **self.summary.to_dict(),
        }

    def to_lines(self) -> Iterator[str]:
        yield f"Metadata ownership mode {self.ownership}"
        if self.worker_required:
            yield "Required permission — Independently authorize the metadata worker for this signed index and policy."
        for title, counts in (
            ("Planned metadata", self.summary.planned),
            ("Metadata omitted by policy", self.summary.omitted),
            ("Unsupported metadata", self.summary.unsupported),
        ):
            for feature, count in sorted(counts.items()):
                yield f"{title} — {feature} ({count})"
        for uid, gid, target_uid, target_gid in sorted(self.summary.owners):
            yield f"Numeric owner {uid}/{gid} → {target_uid}/{target_gid}"
        for name, detected in sorted(self.filesystem.items()):
            yield f"Destination detection — {name} {detected}"


@dataclass(frozen=True, slots=True)
class RecoveryResult:
    plan: RecoveryPlan
    paths: tuple[Path, ...]
    metadata_warnings: tuple[str, ...]
    ciphertext_bytes_processed: int = 0
    allocated_tree_bytes: int = 0
    metadata: MetadataReceipt | None = None


@dataclass(slots=True)
class _ReadProgress:
    identity: SnapshotIdentity
    total: int
    callback: ProgressCallback | None
    processed: int = 0

    def report(self, state: TransferState, part: ObjectId | None = None) -> None:
        _emit(
            self.callback,
            TransferProgress(self.identity, state, self.processed, self.total, part),
        )

    def received(self, part: ObjectId, size: int) -> None:
        self.processed += size
        self.report(TransferState.DOWNLOADING, part)

    @contextmanager
    def track(self) -> Iterator[None]:
        try:
            self.report(TransferState.DOWNLOADING)
            yield
        except TransferCancelled:
            self.report(TransferState.CANCELLED)
            raise
        except PublicationUncertain:
            self.report(TransferState.UNCERTAIN)
            raise
        except BaseException:
            self.report(TransferState.FAILED)
            raise
        else:
            self.report(TransferState.COMPLETE)


@contextmanager
def _archive_blocks(
    reader: SnapshotDownload,
    archive: TransportArchive,
    key: BinaryIO,
    payload: ArchiveIntegrity,
    buffer_size: int,
    meter: _ReadProgress,
    guard: CancellationCheck,
) -> Iterator[Iterator[bytes]]:
    with (
        closing(_archive_chunks(reader, archive, received=meter.received)) as encrypted,
        closing(
            _decoded_tar(encrypted, key.fileno(), payload, buffer_size, guard)
        ) as blocks,
    ):
        yield blocks


def browse_archive(
    reader: SnapshotDownload,
    archive_id: ArchiveId,
    *,
    expected_identity: SnapshotIdentity,
    trusted_keys: Iterable[Path | _PublicKey],
    identity_file: Path,
    progress: ProgressCallback | None = None,
    cancelled: CancellationCheck | None = None,
) -> ArchiveContents:
    """Return a searchable listing only after the complete signed archive authenticates."""
    guard = _cancel_guard(cancelled)
    with _provider_failures(), _identity(identity_file) as key:
        original = os.fstat(key.fileno())
        envelope, index, manifest = _authenticate_reader(
            reader, expected_identity, trusted_keys, key, cancelled
        )
        archive = next(
            (item for item in index.archives if item.archive_id == archive_id), None
        )
        if archive is None:
            raise ObjectNotFound(
                "The archive is absent from the authenticated snapshot."
            )
        payload = next(
            info.payload
            for component in manifest.components
            for info in component.archives
            if info.archive_id == archive_id
        )
        _required_objects(reader, envelope, index.identity, (archive,))
        meter = _ReadProgress(index.identity, archive.ciphertext.size_bytes, progress)
        with (
            meter.track(),
            _archive_blocks(
                reader, archive, key, payload, DEFAULT_BUFFER_SIZE, meter, guard
            ) as blocks,
        ):
            entries = _scan_tar(blocks, ExtractionBudget(), guard)
            if not _same_version(original, os.fstat(key.fileno())):
                raise IntegrityError("The recovery identity changed during browsing.")
            guard()
            meter.report(TransferState.VERIFIED)
        return ArchiveContents(
            index.identity,
            archive.component_id,
            archive_id,
            _integrity(envelope.index).sha256,
            meter.processed,
            entries,
        )


def plan_recovery(
    reader: SnapshotDownload,
    output: Path,
    *,
    expected_identity: SnapshotIdentity,
    trusted_keys: Iterable[Path | _PublicKey],
    identity_file: Path,
    component_ids: Iterable[ComponentId] | None = None,
    group_ids: Iterable[ConsistencyGroupId] | None = None,
    selections: Iterable[ArchiveSelection] | None = None,
    metadata_policy: MetadataPolicy | None = None,
    storage: StorageManager | None = None,
    cancelled: CancellationCheck | None = None,
) -> RecoveryPlan:
    """Authenticate protected metadata and preview extraction without touching its destination."""
    with _provider_failures(), _identity(identity_file) as key:
        original = os.fstat(key.fileno())
        plan, archives, _ = _prepare(
            reader,
            output,
            expected_identity,
            trusted_keys,
            key,
            component_ids,
            group_ids,
            selections,
            storage or StorageManager(),
            cancelled,
        )
        if metadata_policy is None:
            return plan
        preview = _preview_metadata(
            reader, plan, archives, key, metadata_policy, cancelled
        )
        if not _same_version(original, os.fstat(key.fileno())):
            raise IntegrityError("The recovery identity changed during planning.")
        return replace(plan, metadata_preview=preview)


def _preview_metadata(
    reader: SnapshotDownload,
    plan: RecoveryPlan,
    archives: tuple[_PlannedArchive, ...],
    key: BinaryIO,
    policy: MetadataPolicy,
    cancelled: CancellationCheck | None,
) -> MetadataPreview:
    guard = _cancel_guard(cancelled)
    budget = ExtractionBudget()
    summary = MetadataSummary()
    current = os.geteuid(), os.getegid()
    meter = _ReadProgress(plan.identity, plan.estimated_ciphertext_bytes, None)
    for item in archives:
        included = frozenset(item.preview.included_paths) if item.preview else None
        expected = iter(item.contents.entries) if item.contents else None

        def collect(member: _TarMember, _: _TarInput) -> None:
            entry = member.entry
            if expected is not None and next(expected, None) != entry:
                raise IntegrityError("The archive differs from the browsing results.")
            if entry.kind is not ArchiveEntryKind.HARDLINK and (
                included is None or entry.path in included
            ):
                summary.add(
                    member.attrs,
                    plan_entry(member.attrs, entry.kind.value, policy, current),
                )

        with _archive_blocks(
            reader, item.transport, key, item.payload, DEFAULT_BUFFER_SIZE, meter, guard
        ) as blocks:
            _scan_tar(blocks, budget, guard, consume=collect)
        if expected is not None and next(expected, None) is not None:
            raise IntegrityError("The archive differs from the browsing results.")
    guard()
    filesystem: dict[str, str | bool] = {}
    if not plan.issues:
        with _directory(plan.staging_directory) as directory:
            filesystem = filesystem_metadata_capabilities(directory)
    return MetadataPreview(
        policy.ownership.value, policy.requires_worker, summary, filesystem
    )


def restore_snapshot(
    reader: SnapshotDownload,
    output: Path,
    *,
    expected_identity: SnapshotIdentity,
    trusted_keys: Iterable[Path | _PublicKey],
    identity_file: Path,
    component_ids: Iterable[ComponentId] | None = None,
    group_ids: Iterable[ConsistencyGroupId] | None = None,
    selections: Iterable[ArchiveSelection] | None = None,
    metadata_policy: MetadataPolicy | None = None,
    metadata_worker: MetadataWorker | None = None,
    storage: StorageManager | None = None,
    progress: ProgressCallback | None = None,
    cancelled: CancellationCheck | None = None,
) -> RecoveryResult:
    """Authenticate afresh, extract to isolated staging and publish a new tree."""
    if metadata_worker is not None and metadata_policy is None:
        raise MetadataError("An explicit metadata policy is required for the worker.")
    if (
        metadata_policy is not None
        and metadata_policy.requires_worker
        and metadata_worker is None
    ):
        raise MetadataError(
            "This policy requires an independently authorized metadata worker."
        )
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
            selections,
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
        meter = _ReadProgress(plan.identity, plan.estimated_ciphertext_bytes, progress)
        allocated = 0
        metadata_receipt: MetadataReceipt | None = None
        with (
            meter.track(),
            manager.job(
                plan.destination,
                layout=StagingLayout.EXTRACTION,
                check_location=check_location,
            ) as job,
        ):
            job.path.mkdir(mode=0o700)
            with _open_directory(job.path) as root:
                _clear_acl(root)
                os.fchmod(root, 0o700)
                expected: dict[str, set[str]] = defaultdict(set)
                trees: list[tuple[str, str, ExtractionTree]] = []
                budget = ExtractionBudget()
                for planned in archives:
                    archive = planned.transport
                    component, name = str(archive.component_id), str(archive.archive_id)
                    if component not in expected:
                        _private_subdirectory(root, component)
                    expected[component].add(name)
                    job.preflight()
                    with _directory(component, root) as component_fd:
                        _private_subdirectory(component_fd, name)
                        with (
                            _directory(name, component_fd) as archive_fd,
                            _archive_blocks(
                                reader,
                                archive,
                                key,
                                planned.payload,
                                min(job.policy.buffer_size, DEFAULT_BUFFER_SIZE),
                                meter,
                                guard,
                            ) as blocks,
                        ):
                            tree = ExtractionTree(
                                archive_fd,
                                budget,
                                defer_metadata=metadata_policy is not None,
                            )
                            tree.extract(
                                blocks,
                                archive_fd,
                                job,
                                guard,
                                included=frozenset(planned.preview.included_paths)
                                if planned.preview
                                else None,
                                expected=planned.contents.entries
                                if planned.contents
                                else None,
                            )
                            if metadata_policy is None:
                                tree.prepare_directories(archive_fd, job, guard)
                    trees.append((component, name, tree))

                def ready() -> None:
                    nonlocal allocated, metadata_receipt, plan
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
                    allocated = os.fstat(root).st_blocks * 512
                    nodes = (
                        [MetadataNode.directory((), root)]
                        if metadata_policy is not None
                        else []
                    )
                    for component, names in expected.items():
                        with _directory(component, root) as fd:
                            if set(os.listdir(fd)) != names:
                                raise IntegrityError(
                                    "A recovery component container was substituted."
                                )
                            allocated += os.fstat(fd).st_blocks * 512
                            if metadata_policy is not None:
                                nodes.append(MetadataNode.directory((component,), fd))
                    for component, name, tree in trees:
                        with (
                            _directory(component, root) as fd,
                            _directory(name, fd) as archive_fd,
                        ):
                            allocated += tree.validate(archive_fd, guard)
                    if metadata_policy is None:
                        for component, name, tree in trees:
                            with (
                                _directory(component, root) as fd,
                                _directory(name, fd) as archive_fd,
                            ):
                                tree.finish_directories(archive_fd, guard)
                                os.fsync(fd)
                    else:
                        summary = MetadataSummary()
                        current_owner = os.geteuid(), os.getegid()
                        for component, name, tree in trees:
                            for path, kind, (
                                device,
                                inode,
                            ), source, data_version in tree.metadata_entries():
                                guard()
                                if source is not None:
                                    summary.add(
                                        source,
                                        plan_entry(
                                            source, kind, metadata_policy, current_owner
                                        ),
                                    )
                                nodes.append(
                                    MetadataNode(
                                        (component, name, *path),
                                        kind,
                                        device,
                                        inode,
                                        source,
                                        data_version,
                                    )
                                )
                        headroom = job._remaining_staging_bytes()
                        if metadata_worker is not None:
                            worker = session.enter_context(metadata_worker.session())
                            metadata_receipt = worker.prepare(
                                job.staging_name,
                                plan.signed_index_sha256,
                                tuple(nodes),
                                metadata_policy,
                                guard,
                            )
                        else:
                            metadata_receipt = apply_local(
                                root, tuple(nodes), metadata_policy, guard
                            )
                        if (
                            headroom is not None
                            and metadata_receipt.allocated_bytes - allocated > headroom
                        ):
                            raise ResourceLimitExceeded(
                                "Restored metadata exceeds the configured staging limit."
                            )
                        allocated = metadata_receipt.allocated_bytes
                        plan = replace(
                            plan,
                            metadata_preview=MetadataPreview(
                                metadata_policy.ownership.value,
                                metadata_policy.requires_worker,
                                summary,
                                metadata_receipt.capabilities,
                            ),
                        )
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

                meter.report(TransferState.VERIFIED)
                with ExitStack() as session:
                    job.publish(ready)
    return RecoveryResult(
        plan,
        tuple(archive.destination for archive in plan.archives),
        tuple(sorted({warning for _, _, tree in trees for warning in tree.warnings})),
        meter.processed,
        allocated,
        metadata_receipt,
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


def _authenticate_reader(
    reader: SnapshotDownload,
    identity: SnapshotIdentity,
    keys: Iterable[Path | _PublicKey],
    key: BinaryIO,
    cancelled: CancellationCheck | None,
) -> tuple[SnapshotEnvelope, TransportIndex, SnapshotManifest]:
    if not isinstance(identity, SnapshotIdentity):
        raise IntegrityError("Supply an independently selected snapshot identity.")
    envelope = reader.envelope
    index = _authenticate_envelope(envelope, identity, keys, cancelled)
    if reader.index != index:
        raise IntegrityError(
            "The provider index differs from the authenticated envelope."
        )
    manifest = _decrypt_manifest_with_key(
        envelope.encrypted_manifest, key.fileno(), _cancel_guard(cancelled)
    )
    index.validate_against(manifest)
    return envelope, index, manifest


def _required_objects(
    reader: SnapshotDownload,
    envelope: SnapshotEnvelope,
    identity: SnapshotIdentity,
    archives: Iterable[TransportArchive],
) -> tuple[ObjectSpec, ...]:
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
        for archive in archives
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
    return tuple(objects)


@dataclass(frozen=True, slots=True)
class _PlannedArchive:
    transport: TransportArchive
    payload: ArchiveIntegrity
    contents: ArchiveContents | None = None
    preview: ArchiveSelectionPreview | None = None


def _component_scope(
    manifest: SnapshotManifest,
    requested: tuple[ComponentId, ...],
    selected_groups: tuple[ConsistencyGroupId, ...],
    *,
    all_components: bool,
) -> set[ComponentId]:
    groups = {
        group.group_id: group.component_ids for group in manifest.consistency_groups
    }
    if any(group not in groups for group in selected_groups):
        raise ObjectNotFound(
            "A selected consistency group is absent from the snapshot."
        )
    components = {item.component_id for item in manifest.components}
    selected = set(requested)
    for group in selected_groups:
        selected.update(groups[group])
    if all_components:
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
    return selected


def _path_scope(
    index: TransportIndex,
    envelope: SnapshotEnvelope,
    selections: Iterable[ArchiveSelection],
    cancelled: CancellationCheck | None,
) -> dict[ArchiveId, tuple[ArchiveContents, ArchiveSelectionPreview]]:
    signed_digest = _integrity(envelope.index).sha256
    known = {archive.archive_id: archive for archive in index.archives}
    chosen: dict[ArchiveId, tuple[ArchiveContents, ArchiveSelectionPreview]] = {}
    guard = _cancel_guard(cancelled)
    for selection in selections:
        guard()
        contents = selection.contents
        archive = known.get(contents.archive_id)
        if (
            archive is None
            or contents.identity != index.identity
            or contents.component_id != archive.component_id
            or contents.signed_index_sha256 != signed_digest
            or contents.ciphertext_bytes_processed != archive.ciphertext.size_bytes
        ):
            raise IntegrityError(
                "The browsing results belong to a different authenticated archive."
            )
        if contents.archive_id in chosen:
            raise IntegrityError(
                "Combine paths for the same archive into one selection."
            )
        chosen[contents.archive_id] = (contents, _resolve(selection))
    if not chosen:
        raise ObjectNotFound("Select at least one authenticated archive and path.")
    return chosen


def _prepare(
    reader: SnapshotDownload,
    output: Path,
    identity: SnapshotIdentity,
    keys: Iterable[Path | _PublicKey],
    key: BinaryIO,
    component_ids: Iterable[ComponentId] | None,
    group_ids: Iterable[ConsistencyGroupId] | None,
    selections: Iterable[ArchiveSelection] | None,
    storage: StorageManager,
    cancelled: CancellationCheck | None,
) -> tuple[RecoveryPlan, tuple[_PlannedArchive, ...], _LocationCheck]:
    envelope, index, manifest = _authenticate_reader(
        reader, identity, keys, key, cancelled
    )
    signing_key_id = index.signing_key_id
    if signing_key_id is None:
        raise IntegrityError("The authenticated snapshot has no signing key ID.")
    requested = tuple(component_ids) if component_ids is not None else ()
    selected_groups = tuple(group_ids) if group_ids is not None else ()
    chosen = {}
    if selections is not None:
        if component_ids is not None or group_ids is not None:
            raise IntegrityError(
                "Choose file selections separately from component and consistency-group selections."
            )
        chosen = _path_scope(index, envelope, selections, cancelled)
        selected = {
            archive.component_id
            for archive in index.archives
            if archive.archive_id in chosen
        }
    else:
        selected = _component_scope(
            manifest,
            requested,
            selected_groups,
            all_components=component_ids is None and group_ids is None,
        )
    selected_order = tuple(
        item.component_id
        for item in manifest.components
        if item.component_id in selected
    )
    payloads = {
        archive.archive_id: archive.payload
        for component in manifest.components
        if component.component_id in selected
        for archive in component.archives
    }
    archives = tuple(
        _PlannedArchive(
            archive,
            payloads[archive.archive_id],
            *chosen.get(archive.archive_id, (None, None)),
        )
        for archive in index.archives
        if archive.archive_id in payloads
        and (not chosen or archive.archive_id in chosen)
    )

    destination = _absolute(output)
    staging = _absolute(storage.policy.staging_directory or destination.parent)
    check_location = _location_check(reader, manifest)
    existing, available, reserve, issues = _probe(
        destination, staging, storage, check_location
    )
    planned = tuple(
        RecoveryArchive(
            item.transport.component_id,
            item.transport.archive_id,
            destination
            / str(item.transport.component_id)
            / str(item.transport.archive_id),
            item.transport.ciphertext.size_bytes,
            item.preview.selected_stored_bytes
            if item.preview
            else item.payload.size_bytes,
            tuple(ObjectId(part.part_id) for part in item.transport.parts),
        )
        for item in archives
    )
    objects = _required_objects(
        reader, envelope, identity, (item.transport for item in archives)
    )
    previews = tuple(item.preview for item in archives if item.preview is not None)
    if previews:
        warnings = [
            "Selected archives require a full ciphertext read. The extraction estimate counts stored file data once per inode before filesystem overhead.",
            "File selection preserves paths and hard-link dependencies. Use component or group selection for application dependencies.",
        ]
        if any(item.contains_symlinks for item in previews):
            warnings.append(
                "Symbolic links are preserved as links and may be dangling if their targets are unselected."
            )
    else:
        warnings = [
            "Version 1 estimates use the protected TAR byte counts. Sparse logical sizes and filesystem allocation may differ."
        ]
    if any(
        selected.intersection(group.component_ids)
        and not selected.issuperset(group.component_ids)
        for group in manifest.consistency_groups
    ):
        warnings.append("The selection includes only part of a consistency group.")
    estimated = sum(archive.estimated_extraction_bytes for archive in planned)
    if (
        available is not None
        and reserve is not None
        and estimated > max(0, available - reserve)
    ):
        warnings.append(
            "The extraction estimate exceeds available bytes above the reserve."
        )
    limit = storage.policy.maximum_staging_bytes
    if limit is not None and estimated > limit:
        warnings.append("The extraction estimate exceeds the configured staging limit.")
    plan = RecoveryPlan(
        identity,
        signing_key_id,
        requested,
        selected_groups,
        selected_order,
        tuple(
            item
            for item in manifest.dependencies
            if not previews and item.component_id in selected
        ),
        planned,
        objects,
        destination,
        staging,
        existing,
        available,
        reserve,
        limit,
        issues,
        tuple(warnings),
        previews,
        _integrity(envelope.index).sha256,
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
