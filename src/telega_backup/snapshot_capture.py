"""Capture a version 1 snapshot directly into managed encrypted parts."""

import hashlib
import os
import shutil
import tarfile
from collections.abc import Callable, Iterable, Mapping
from contextlib import ExitStack
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO, Protocol
from uuid import uuid4

from .archive import (
    _CaptureAudit,
    _check_cancelled,
    _check_output_path,
    _check_tree,
    _exclusion,
    _fd_path,
    _open_directory,
    _tar_command,
)
from .archive_parts import (
    DEFAULT_PART_SIZE,
    _child_directory,
    _new_file,
    _part_name,
    _regular_file,
    _safe_error,
    _same_version,
    _sync_file,
)
from .encrypted_archive import _recipient_arguments, _stream_encrypted
from .errors import ArchiveError
from .manifests import (
    ArchiveId,
    ArchiveIntegrity,
    ArchiveMetadata,
    BackupState,
    BackupTimestamps,
    ComponentId,
    ComponentManifest,
    PartId,
    SnapshotManifest,
    TransportArchive,
    TransportIndex,
    TransportPart,
)
from .signatures import _trusted_key
from .snapshot import _METADATA_LIMIT, _finalize_snapshot
from .storage import StagingLayout, StorageJob, StorageManager

_MAX_PARTS = _METADATA_LIMIT // 256


@dataclass(frozen=True)
class CompletedPart:
    """A synchronized part available to a synchronous, read-only consumer."""

    component_id: ComponentId
    archive_id: ArchiveId
    part: TransportPart
    path: Path


class _RollingCapture(Protocol):
    def protected_directories(self) -> tuple[int, ...]: ...

    def start(self, job: StorageJob) -> None: ...

    def reserve(self) -> None: ...

    def ready(self, part: CompletedPart) -> None: ...

    def drain(self) -> None: ...

    def close(self) -> None: ...


def capture_snapshot(
    draft: SnapshotManifest,
    output: str | os.PathLike[str],
    *,
    recipients: Iterable[str],
    signing_key: str | os.PathLike[str],
    signing_public_key: str | os.PathLike[str],
    part_size: int | None = DEFAULT_PART_SIZE,
    storage: StorageManager | None = None,
    exclusions: Mapping[ComponentId, Iterable[str]] | None = None,
    secret_paths: Iterable[str | os.PathLike[str]] = (),
    on_part: Callable[[CompletedPart], None] | None = None,
    cancelled: Callable[[], bool] | None = None,
    _rolling: _RollingCapture | None = None,
) -> TransportIndex:
    """Capture one archive per draft component and atomically publish the snapshot.

    The part callback runs inline before capture resumes. Its path is provisional
    and may only be read during the callback. Callback failure aborts the job.
    """
    if (
        draft.state is not BackupState.DRAFT
        or not draft.components
        or any(component.archives for component in draft.components)
    ):
        raise ArchiveError("Supply a draft snapshot with uncaptured components.")
    if part_size is not None and (type(part_size) is not int or part_size < 1):
        raise ArchiveError("The maximum part size must be a positive byte count.")
    if exclusions and set(exclusions) - {
        member.component_id for member in draft.components
    }:
        raise ArchiveError("Exclusions must refer to selected components.")
    _check_cancelled(cancelled)
    options = _recipient_arguments(recipients)
    signer = _trusted_key(signing_public_key)
    tar = shutil.which("tar")
    if tar is None:
        raise ArchiveError("GNU TAR is required to create a snapshot.")

    manager = storage or StorageManager()
    try:
        with ExitStack() as opened:
            secrets = _RegisteredSecrets(opened, (signing_key, *secret_paths))
            sources = {
                component.component_id: opened.enter_context(
                    _open_directory(Path(component.source.path), preserve_atime=True)
                )
                for component in draft.components
            }
            audits: dict[ComponentId, tuple[tuple[str, ...], int, int]] = {}

            def check_locations(
                destination: int, staging: int, root: int | None
            ) -> None:
                protected = _rolling.protected_directories() if _rolling else ()
                staging_locations = tuple(
                    os.fstat(fd) for fd in (staging, root, *protected) if fd is not None
                )
                for component_id, source in sources.items():
                    _check_output_path(source, destination, staging, root, *protected)
                    selected = (exclusions or {}).get(component_id, ())
                    if isinstance(selected, str):
                        selected = (selected,)
                    patterns = tuple(_exclusion(pattern) for pattern in selected)
                    audit = _CaptureAudit(staging_locations, secrets.inodes)
                    members = _check_tree(
                        source, "", patterns, os.fstat(destination), cancelled, audit
                    )
                    # Account for logical data, TAR headers and possible expansion.
                    estimate = (
                        audit.estimated_tar_bytes
                        + audit.estimated_tar_bytes // 16
                        + 65_536
                    )
                    audits[component_id] = (patterns, members, estimate)
                secrets.check()

            job = opened.enter_context(
                manager.job(
                    output,
                    check_location=check_locations,
                    layout=StagingLayout.ROLLING
                    if _rolling
                    else StagingLayout.SNAPSHOT,
                )
            )
            if _rolling is None:
                job.preflight(sum(estimate for _, _, estimate in audits.values()))
            else:
                opened.callback(_rolling.close)
                _rolling.start(job)
            job.path.mkdir(mode=0o700)
            if _rolling is not None:
                job.sync_staging()
            root = opened.enter_context(_open_directory(job.path))
            component_records = []
            archives = []
            part_count = 0

            def ready(part: CompletedPart) -> None:
                nonlocal part_count
                part_count += 1
                if part_count > _MAX_PARTS:
                    raise ArchiveError(
                        "Too many parts for a version 1 transport index. Increase the part size."
                    )
                _check_cancelled(cancelled)
                secrets.check()
                if _rolling is not None:
                    _rolling.ready(part)
                if on_part is not None:
                    on_part(part)

            for component in draft.components:
                component_id = component.component_id
                patterns, members, _ = audits[component_id]
                secrets.check()
                record, archive = _capture_component(
                    component,
                    root,
                    sources[component_id],
                    os.path.abspath(tar),
                    job,
                    options,
                    part_size,
                    patterns,
                    members,
                    ready,
                    cancelled,
                    reserve=_rolling.reserve if _rolling else None,
                )
                component_records.append(record)
                archives.append(archive)
            snapshot = replace(
                draft,
                state=BackupState.COMPLETED,
                timestamps=BackupTimestamps(
                    draft.timestamps.created_at, datetime.now(UTC)
                ),
                components=tuple(component_records),
            )
            if _rolling is not None:
                _rolling.drain()
            secrets.check()
            index = _finalize_snapshot(
                job.path,
                snapshot,
                tuple(archives),
                options,
                signer,
                secrets.signing_key,
                cancelled,
                job=job,
                verify_local_parts=_rolling is None,
            )

            def before_publish() -> None:
                _check_cancelled(cancelled)
                secrets.check()
                for source in sources.values():
                    _check_output_path(source, job.destination_fd, job.staging_fd)

            job.publish(before_publish)
    except (OSError, ValueError, RecursionError, tarfile.TarError) as error:
        raise ArchiveError(f"Snapshot capture failed. {_safe_error(error)}") from None
    return index


class _RegisteredSecrets:
    def __init__(
        self, opened: ExitStack, paths: tuple[str | os.PathLike[str], ...]
    ) -> None:
        self._files = []
        self.inodes: set[tuple[int, int]] = set()
        for requested in paths:
            try:
                path = Path(requested)
                stream = opened.enter_context(
                    _regular_file(path.resolve(strict=True), "registered secret")
                )
                attributes = os.fstat(stream.fileno())
            except (OSError, RuntimeError, ValueError):
                raise ArchiveError(
                    "A registered secret could not be pinned for exclusion."
                ) from None
            self._files.append((path, stream, attributes))
            self.inodes.add((attributes.st_dev, attributes.st_ino))
        self.signing_key = self._files[0][1]
        self.check()

    def check(self) -> None:
        for path, stream, original in self._files:
            actual = os.fstat(stream.fileno())
            try:
                current = path.stat()
            except OSError:
                raise ArchiveError(
                    "A registered secret or its aliases changed during capture."
                ) from None
            if not _same_version(original, actual) or not _same_version(
                original, current
            ):
                raise ArchiveError(
                    "A registered secret or its aliases changed during capture."
                )


def _capture_component(
    component: ComponentManifest,
    root: int,
    source: int,
    tar: str,
    job: StorageJob,
    recipients: list[str],
    part_size: int | None,
    patterns: tuple[str, ...],
    members: int,
    ready: Callable[[CompletedPart], None],
    cancelled: Callable[[], bool] | None,
    *,
    reserve: Callable[[], None] | None,
) -> tuple[ComponentManifest, TransportArchive]:
    archive_id = ArchiveId(uuid4())
    name = str(component.component_id)
    os.mkdir(name, mode=0o700, dir_fd=root)
    with _child_directory(root, name) as parent:
        os.mkdir(str(archive_id), mode=0o700, dir_fd=parent)
        if reserve is not None:
            os.fsync(parent)
            os.fsync(root)
        with (
            _child_directory(parent, str(archive_id)) as directory,
            ExitStack() as files,
        ):
            writer = _PartWriter(
                files,
                job,
                directory,
                component.component_id,
                archive_id,
                part_size,
                ready,
                reserve,
            )
            payload = _stream_encrypted(
                _tar_command(tar, patterns, job.staging_name),
                source,
                members,
                recipients,
                job.policy.compression_level,
                job.policy.compression_threads,
                writer.write,
                cancelled,
                buffer_size=job.policy.buffer_size,
            )
            archive = writer.finish()
            os.fsync(directory)
        os.fsync(parent)
    record = ArchiveMetadata(archive_id, datetime.now(UTC), payload)
    return replace(component, archives=(record,)), archive


class _PartWriter:
    def __init__(
        self,
        files: ExitStack,
        job: StorageJob,
        directory: int,
        component: ComponentId,
        archive: ArchiveId,
        limit: int | None,
        ready: Callable[[CompletedPart], None],
        reserve: Callable[[], None] | None,
    ) -> None:
        self._file = files.enter_context(ExitStack())
        self._job = job
        self._directory = directory
        self._component = component
        self._archive = archive
        self._limit = limit
        self._ready = ready
        self._reserve = reserve
        self._parts: list[TransportPart] = []
        self._output: BinaryIO | None = None
        self._total = 0
        self._digest = hashlib.sha256()

    def write(self, data: bytes) -> None:
        remaining = memoryview(data)
        while remaining:
            if self._output is None:
                if self._reserve is not None:
                    self._reserve()
                self._identifier = PartId(uuid4())
                self._path = _fd_path(self._directory) / _part_name(self._identifier)
                self._output = self._file.enter_context(_new_file(self._path))
                self._size = 0
                self._part_digest = hashlib.sha256()
            allowance = (
                len(remaining) if self._limit is None else self._limit - self._size
            )
            fragment = remaining[:allowance]
            self._job.write(self._output, fragment)
            self._part_digest.update(fragment)
            self._digest.update(fragment)
            self._size += len(fragment)
            self._total += len(fragment)
            remaining = remaining[len(fragment) :]
            if self._size == self._limit:
                self._complete_part()

    def _complete_part(self) -> None:
        if self._output is None:
            return
        _sync_file(self._output)
        self._file.close()
        self._output = None
        if self._reserve is not None:
            # A durable transfer intent must not reference an unsynced directory entry.
            os.fsync(self._directory)
        part = TransportPart(
            self._identifier,
            len(self._parts) + 1,
            ArchiveIntegrity(self._size, self._part_digest.hexdigest()),
        )
        self._parts.append(part)
        self._ready(CompletedPart(self._component, self._archive, part, self._path))

    def finish(self) -> TransportArchive:
        self._complete_part()
        if not self._parts:
            raise ArchiveError("The pipeline produced an empty archive.")
        return TransportArchive(
            self._component,
            self._archive,
            ArchiveIntegrity(self._total, self._digest.hexdigest()),
            tuple(self._parts),
        )
