"""Exercise provider storage and recovery with disposable signed snapshots."""

import errno
import hashlib
import os
import random
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import cast
from uuid import uuid4

import pytest

from telega_backup.encrypted_archive import create_encrypted_archive
from telega_backup.errors import ArchiveError
from telega_backup.local_storage import LocalStorageProvider
from telega_backup.manifests import (
    BackupState,
    BackupTimestamps,
    ComponentId,
    ComponentManifest,
    RepositoryId,
    ServerId,
    SnapshotId,
    SnapshotIdentity,
    SnapshotManifest,
    SourceMetadata,
    TransportArchive,
    TransportIndex,
)
from telega_backup.snapshot import publish_snapshot, verify_snapshot
from telega_backup.snapshot_capture import capture_snapshot
from telega_backup.snapshot_transfer import upload_snapshot
from telega_backup.storage import StorageJob, StorageManager, StoragePolicy
from telega_backup.storage_provider import (
    AlreadyExists,
    IntegrityError,
    MetadataObject,
    ObjectId,
    ObjectNotFound,
    ProviderError,
    ResourceLimitExceeded,
    SnapshotEnvelope,
    StorageProvider,
    TransferCancelled,
    TransferProgress,
    TransferState,
    TransferUncertain,
    UnsafeStoragePath,
    metadata_object_id,
)


def _run(*args: str | Path) -> bytes:
    return subprocess.run(args, capture_output=True, check=True, timeout=15).stdout


def _storage(**limits) -> StorageManager:
    return StorageManager(
        StoragePolicy(buffer_size=2048, minimum_free_bytes=0, **limits)
    )


@dataclass(frozen=True)
class Backup:
    source: Path
    root: Path
    index: TransportIndex
    draft: SnapshotManifest
    signer: Path
    public: Path
    recovery: Path
    recipient: str
    data: dict[ComponentId, bytes]

    @property
    def identity(self) -> SnapshotIdentity:
        return self.index.identity

    @property
    def stored(self) -> Path:
        identity = self.identity
        return (
            self.root
            / str(identity.repository_id)
            / str(identity.server_id)
            / str(identity.snapshot_id)
        )

    @property
    def envelope(self) -> SnapshotEnvelope:
        return SnapshotEnvelope(
            *(
                (self.source / name).read_bytes()
                for name in (
                    "transport.json",
                    "transport.json.minisig",
                    "snapshot.json.age",
                )
            )
        )

    def provider(self, **limits) -> LocalStorageProvider:
        return LocalStorageProvider(
            self.root, storage=_storage(staging_directory=self.root, **limits)
        )

    def upload(self, **options) -> TransportIndex:
        return upload_snapshot(
            self.provider(), self.source, trusted_keys=(self.public,), **options
        )

    def recover(self, output: Path, **options) -> tuple[Path, ...]:
        return self.provider().recover_snapshot(
            self.identity,
            output,
            trusted_keys=(self.public,),
            identity_file=self.recovery,
            storage=_storage(),
            **options,
        )


@pytest.fixture
def backup(tmp_path: Path, synthetic_source: Path) -> Backup:
    for tool in ("tar", "zstd", "age", "age-keygen", "minisign"):
        if shutil.which(tool) is None:
            pytest.fail(f"Storage provider tests require {tool}.")
    keys = tmp_path / "disposable-keys"
    keys.mkdir(mode=0o700)
    signer, public, recovery = (
        keys / name for name in ("signer", "public", "recovery")
    )
    _run("minisign", "-G", "-W", "-s", signer, "-p", public)
    _run("age-keygen", "-o", recovery)
    recipient = _run("age-keygen", "-y", recovery).decode().strip()
    second = tmp_path / "other-source"
    second.mkdir()
    fixture_data = random.Random(881)
    components = []
    data = {}
    for path in (synthetic_source, second):
        identifier = ComponentId(uuid4())
        data[identifier] = fixture_data.randbytes(40 * 1024)
        (path / "data.bin").write_bytes(data[identifier])
        components.append(
            ComponentManifest(identifier, "application", SourceMetadata(str(path)), ())
        )
    draft = SnapshotManifest(
        SnapshotIdentity(RepositoryId(uuid4()), ServerId(uuid4()), SnapshotId(uuid4())),
        BackupState.DRAFT,
        BackupTimestamps(datetime.now(UTC)),
        tuple(components),
    )
    source = tmp_path / "original-snapshot"
    index = capture_snapshot(
        draft,
        source,
        recipients=(recipient,),
        signing_key=signer,
        signing_public_key=public,
        part_size=8 * 1024,
        storage=_storage(),
    )
    root = tmp_path / "store"
    root.mkdir(mode=0o700)
    return Backup(source, root, index, draft, signer, public, recovery, recipient, data)


def _part(root: Path, archive: TransportArchive, index: int = 0) -> Path:
    return (
        root
        / str(archive.component_id)
        / str(archive.archive_id)
        / f"{archive.parts[index].part_id}.part"
    )


def test_full_and_selective_recovery_without_original_state(
    backup: Backup, tmp_path: Path
) -> None:
    provider: StorageProvider = backup.provider()
    caps = provider.capabilities
    assert caps.directory_listing and caps.atomic_snapshot_publication
    assert not caps.object_deletion and not caps.resumable_transfers
    identity = backup.identity
    keys = (backup.public,)
    assert (
        tuple(
            provider.discover_snapshots(
                identity.repository_id, identity.server_id, trusted_keys=keys
            )
        )
        == ()
    )

    events = []
    assert backup.upload(progress=events.append) == backup.index
    states = [event.state for event in events if event.object_id is None]
    assert states[0] is TransferState.VERIFYING
    assert states[-2:] == [TransferState.VERIFIED, TransferState.COMPLETE]
    assert any(
        event.state is TransferState.UPLOADING and event.object_id for event in events
    )
    assert all(0 <= event.bytes_processed <= event.total_bytes for event in events)
    original = {
        path.relative_to(backup.source): path.read_bytes()
        for path in backup.source.rglob("*")
        if path.is_file()
    }
    stored = {
        path.relative_to(backup.stored): path.read_bytes()
        for path in backup.stored.rglob("*")
        if path.is_file()
    }
    assert stored == original
    for path in (backup.stored, *backup.stored.rglob("*")):
        assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600)
    shutil.rmtree(backup.source)
    for component in backup.draft.components:
        shutil.rmtree(component.source.path)
    backup.signer.unlink()

    reopened = LocalStorageProvider(backup.root, storage=_storage())
    assert tuple(
        reopened.discover_snapshots(
            identity.repository_id, identity.server_id, trusted_keys=keys
        )
    ) == (identity,)
    assert (
        verify_snapshot(
            backup.stored,
            trusted_keys=keys,
            identity_file=backup.recovery,
            expected_identity=identity,
        ).state
        is BackupState.COMPLETED
    )
    downloads = []
    identifiers = {str(identifier): data for identifier, data in backup.data.items()}

    def record_download(event: TransferProgress) -> None:
        downloads.append(event)
        if event.state is TransferState.DOWNLOADING:
            artifacts = [
                path
                for path in (tmp_path / ".telega-staging").rglob("*")
                if path.is_file()
            ]
            assert any(path.suffix == ".tar" for path in artifacts)
            assert all(
                path.name in {".owner", ".job"} or path.suffix == ".tar"
                for path in artifacts
            )

    recovered = reopened.recover_snapshot(
        identity,
        tmp_path / "full",
        trusted_keys=keys,
        identity_file=backup.recovery,
        storage=_storage(),
        progress=record_download,
    )
    assert len(recovered) == 2
    for tar in recovered:
        assert _run("tar", "-xOf", tar, "./data.bin") == identifiers[tar.parent.name]
    assert any(event.state is TransferState.DOWNLOADING for event in downloads)
    assert any(event.state is TransferState.VERIFIED for event in downloads)
    assert any(event.state is TransferState.COMPLETE for event in downloads)
    assert not list((tmp_path / "full").rglob("*.age"))
    selected = backup.index.archives[1].component_id
    (tar,) = backup.recover(tmp_path / "selective", component_ids=(selected,))
    assert _run("tar", "-xOf", tar, "./data.bin") == backup.data[selected]


def test_stream_download_is_bounded_and_requires_verification(backup: Backup) -> None:
    backup.upload()
    with backup.provider().open_snapshot(
        backup.identity, trusted_keys=(backup.public,)
    ) as reader:
        part = backup.index.archives[0].parts[0]
        digest = hashlib.sha256()
        with reader.download_object(ObjectId(part.part_id)) as chunks:
            for chunk in chunks:
                assert len(chunk) <= 2048
                digest.update(chunk)
        assert digest.hexdigest() == part.integrity.sha256
        metadata = metadata_object_id(backup.identity, MetadataObject.SIGNATURE)
        assert metadata in {item.object_id for item in reader.objects}
        with reader.download_object(metadata) as chunks:
            assert b"".join(chunks) == backup.envelope.signature
        with pytest.raises(ProviderError, match="before verification"):
            with reader.download_object(ObjectId(part.part_id)) as chunks:
                next(chunks)
        with pytest.raises(ObjectNotFound):
            with reader.download_object(cast(ObjectId, "../../transport.json")):
                pytest.fail("Object IDs must not be interpreted as paths")
    with pytest.raises(ProviderError, match="has closed"):
        with reader.download_object(metadata):
            pytest.fail("A closed download session must not reopen an object")


@pytest.mark.parametrize(
    "damage",
    ["corrupt", "missing", "substitute", "symlink", "hardlink", "world-readable"],
)
def test_corrupt_missing_and_unsafe_objects(
    backup: Backup, tmp_path: Path, damage: str
) -> None:
    backup.upload()
    archive = backup.index.archives[0]
    path = _part(backup.stored, archive)
    expected: type[ProviderError] = IntegrityError
    if damage == "corrupt":
        data = path.read_bytes()
        path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
    elif damage == "missing":
        path.unlink()
        expected = ObjectNotFound
    elif damage == "substitute":
        path.write_bytes(_part(backup.stored, backup.index.archives[1]).read_bytes())
    elif damage == "world-readable":
        path.chmod(0o644)
        expected = UnsafeStoragePath
    else:
        outside = tmp_path / "outside"
        outside.write_bytes(path.read_bytes())
        outside.chmod(0o600)
        path.unlink()
        if damage == "symlink":
            path.symlink_to(outside)
        else:
            path.hardlink_to(outside)
        expected = UnsafeStoragePath
    with backup.provider().open_snapshot(
        backup.identity, trusted_keys=(backup.public,)
    ) as reader:
        with (
            pytest.raises(expected),
            reader.download_object(ObjectId(archive.parts[0].part_id)) as chunks,
        ):
            b"".join(chunks)
    with pytest.raises(expected):
        backup.recover(tmp_path / "no-output")
    assert not (tmp_path / "no-output").exists()
    assert _storage().inspect(tmp_path).abandoned_jobs == 0


def test_wrong_catalog_identity_and_signature(backup: Backup) -> None:
    backup.upload()
    different = replace(backup.identity, snapshot_id=SnapshotId(uuid4()))
    shutil.copytree(backup.stored, backup.stored.with_name(str(different.snapshot_id)))
    with pytest.raises(IntegrityError, match="signature, identity"):
        with backup.provider().open_snapshot(different, trusted_keys=(backup.public,)):
            pytest.fail(
                "A signed snapshot from a different identifier must be rejected"
            )
    signature = backup.stored / "transport.json.minisig"
    signature.write_bytes(
        signature.read_bytes().replace(b"Telega Backup", b"CHANGED", 1)
    )
    with pytest.raises(IntegrityError):
        with backup.provider().open_snapshot(
            backup.identity, trusted_keys=(backup.public,)
        ):
            pytest.fail("A modified signature must be rejected")


def test_selective_recovery_uses_only_selected_objects(
    backup: Backup, tmp_path: Path
) -> None:
    backup.upload()
    first, second = backup.index.archives
    _part(backup.stored, second).unlink()
    (tar,) = backup.recover(tmp_path / "selected", component_ids=(first.component_id,))
    assert _run("tar", "-xOf", tar, "./data.bin") == backup.data[first.component_id]
    with pytest.raises(ObjectNotFound):
        backup.recover(tmp_path / "complete")
    assert not (tmp_path / "complete").exists()


def test_publication_requires_complete_object_set_and_preserves_existing(
    backup: Backup,
) -> None:
    provider = backup.provider()
    keys = (backup.public,)
    with (
        pytest.raises(IntegrityError, match="missing required"),
        provider.begin_upload(
            backup.identity, backup.envelope, trusted_keys=keys
        ) as transfer,
    ):
        assert transfer.state is TransferState.UPLOADING
        assert (
            tuple(
                provider.discover_snapshots(
                    backup.identity.repository_id,
                    backup.identity.server_id,
                    trusted_keys=keys,
                )
            )
            == ()
        )
        transfer.publish()
    assert transfer.state is TransferState.FAILED
    assert not backup.stored.exists()

    part = backup.index.archives[0].parts[0]
    with (
        pytest.raises(AlreadyExists),
        provider.begin_upload(
            backup.identity, backup.envelope, trusted_keys=keys
        ) as repeated,
    ):
        for _ in range(2):
            with _part(backup.source, backup.index.archives[0]).open("rb") as stream:
                repeated.upload_object(ObjectId(part.part_id), stream)
    assert not backup.stored.exists()
    backup.upload()
    original = (backup.stored / "transport.json").read_bytes()
    with pytest.raises(AlreadyExists):
        backup.upload()
    assert (backup.stored / "transport.json").read_bytes() == original


def test_upload_checks_bytes_independently_from_source(
    backup: Backup, monkeypatch: pytest.MonkeyPatch
) -> None:
    write = StorageJob.write
    phases = []

    def corrupt(job: StorageJob, stream, data) -> None:
        if os.readlink(f"/proc/self/fd/{stream.fileno()}").endswith(".part"):
            data = bytes([data[0] ^ 1]) + data[1:]
        write(job, stream, data)

    monkeypatch.setattr(StorageJob, "write", corrupt)
    with pytest.raises(IntegrityError, match="SHA-256"):
        backup.upload(progress=lambda event: phases.append(event.state))
    assert TransferState.VERIFYING in phases
    assert phases[-1] is TransferState.FAILED
    assert TransferState.COMPLETE not in phases
    assert not backup.stored.exists()
    assert _storage().inspect(backup.root).abandoned_jobs == 0


@pytest.mark.parametrize("operation", ["upload", "recovery"])
def test_interruption_discards_incomplete_outputs(
    backup: Backup, tmp_path: Path, operation: str
) -> None:
    cancelled = False
    phases = []

    def cancel(event: TransferProgress) -> None:
        nonlocal cancelled
        phases.append(event.state)
        if (
            event.object_id is not None
            and event.object_id.version == 4
            and event.bytes_processed
        ):
            cancelled = True

    if operation == "recovery":
        backup.upload()
    with pytest.raises(TransferCancelled):
        if operation == "recovery":
            backup.recover(
                tmp_path / "output", cancelled=lambda: cancelled, progress=cancel
            )
        else:
            backup.upload(cancelled=lambda: cancelled, progress=cancel)
    assert phases[-1] is TransferState.CANCELLED
    assert not (tmp_path / "output").exists()
    assert backup.stored.exists() is (operation == "recovery")
    assert _storage().inspect(tmp_path).abandoned_jobs == 0
    assert _storage().inspect(backup.root).abandoned_jobs == 0


@pytest.mark.parametrize("failure", [errno.ENOSPC, errno.EDQUOT, None])
def test_provider_storage_limits(
    backup: Backup, monkeypatch: pytest.MonkeyPatch, failure: int | None
) -> None:
    if failure is None:
        provider = backup.provider(maximum_staging_bytes=32 * 1024)
    else:
        write = StorageJob.write

        def fail(job: StorageJob, stream, data) -> None:
            if os.readlink(f"/proc/self/fd/{stream.fileno()}").endswith(".part"):
                raise OSError(failure, os.strerror(failure))
            write(job, stream, data)

        monkeypatch.setattr(StorageJob, "write", fail)
        provider = backup.provider()
    with pytest.raises(ResourceLimitExceeded):
        upload_snapshot(provider, backup.source, trusted_keys=(backup.public,))
    assert not backup.stored.exists()
    assert _storage().inspect(backup.root).abandoned_jobs == 0


def test_recovery_respects_destination_limits(backup: Backup, tmp_path: Path) -> None:
    backup.upload()
    with pytest.raises(ResourceLimitExceeded):
        backup.provider().recover_snapshot(
            backup.identity,
            tmp_path / "too-small",
            trusted_keys=(backup.public,),
            identity_file=backup.recovery,
            storage=_storage(maximum_staging_bytes=32 * 1024),
        )
    assert not (tmp_path / "too-small").exists()
    assert _storage().inspect(tmp_path).abandoned_jobs == 0


def test_failed_recovery_pipeline_discards_staged_tar(
    backup: Backup, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backup.upload()
    utilities = tmp_path / "disposable-utilities"
    utilities.mkdir()
    command = utilities / "zstd"
    command.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdin.buffer.read()\n"
        "sys.stdout.buffer.write(bytes(512))\nraise SystemExit(17)\n"
    )
    command.chmod(0o700)
    monkeypatch.setenv("PATH", str(utilities) + os.pathsep + os.environ["PATH"])
    with pytest.raises(IntegrityError, match="Zstandard decompression failed"):
        backup.recover(tmp_path / "not-published")
    assert not (tmp_path / "not-published").exists()
    assert _storage().inspect(tmp_path).abandoned_jobs == 0


def test_publication_uncertainty_keeps_verified_result(
    backup: Backup, monkeypatch: pytest.MonkeyPatch
) -> None:
    sync = os.fsync
    events = []

    def fail_parent(fd: int) -> None:
        if (
            backup.stored.exists()
            and Path(os.readlink(f"/proc/self/fd/{fd}")) == backup.stored.parent
        ):
            raise OSError(errno.EIO, "Injected directory sync failure")
        sync(fd)

    monkeypatch.setattr(os, "fsync", fail_parent)
    with pytest.raises(TransferUncertain):
        backup.upload(progress=events.append)
    assert events[-1].state is TransferState.UNCERTAIN
    assert (
        verify_snapshot(
            backup.stored, trusted_keys=(backup.public,), identity_file=backup.recovery
        ).identity
        == backup.identity
    )


def test_catalog_and_recovery_paths_never_redirect_into_existing_data(
    backup: Backup, tmp_path: Path
) -> None:
    outside = tmp_path / "other"
    outside.mkdir(mode=0o700)
    repo = backup.root / str(backup.identity.repository_id)
    repo.symlink_to(outside, target_is_directory=True)
    with pytest.raises(UnsafeStoragePath):
        backup.upload()
    assert not list(outside.iterdir())
    repo.unlink()
    backup.upload()
    with (
        pytest.raises(UnsafeStoragePath),
        LocalStorageProvider(backup.stored).begin_upload(
            backup.identity, backup.envelope, trusted_keys=(backup.public,)
        ),
    ):
        pytest.fail("A stored snapshot must not become a transfer destination")
    with pytest.raises(UnsafeStoragePath):
        backup.recover(backup.stored / "recovered")
    assert not (backup.stored / ".telega-staging").exists()


def test_legacy_capture_remains_compatible(backup: Backup, tmp_path: Path) -> None:
    component = backup.draft.components[0]
    archive = tmp_path / "original.tar.zst.age"
    captured = create_encrypted_archive(
        component.source.path, archive, recipients=(backup.recipient,)
    )
    manifest = replace(
        backup.draft,
        identity=replace(backup.identity, snapshot_id=SnapshotId(uuid4())),
        state=BackupState.COMPLETED,
        timestamps=BackupTimestamps(
            backup.draft.timestamps.created_at, datetime.now(UTC)
        ),
        components=(replace(component, archives=(captured.archive,)),),
    )
    prior = tmp_path / "legacy"
    previous = publish_snapshot(
        manifest,
        {captured.archive.archive_id: (archive, captured)},
        prior,
        recipients=(backup.recipient,),
        signing_key=backup.signer,
        signing_public_key=backup.public,
        part_size=None,
    )
    provider = backup.provider()
    assert upload_snapshot(provider, prior, trusted_keys=(backup.public,)) == previous
    (restored,) = provider.recover_snapshot(
        manifest.identity,
        tmp_path / "compatible",
        trusted_keys=(backup.public,),
        identity_file=backup.recovery,
        storage=_storage(),
    )
    assert (
        _run("tar", "-xOf", restored, "./data.bin")
        == backup.data[component.component_id]
    )


def test_recovery_artifacts_are_unknown_to_existing_snapshot_jobs(
    tmp_path: Path,
) -> None:
    storage = _storage()
    with pytest.raises(ArchiveError, match="unknown artifact"):
        with storage.job(tmp_path / "old-job") as job:
            job.path.mkdir(mode=0o700)
            child = job.path / str(uuid4())
            child.mkdir(mode=0o700)
            artifact = child / f"{uuid4()}.tar"
            artifact.write_bytes(b"unrecognized fixture")
            artifact.chmod(0o600)
    report = storage.inspect(tmp_path, cleanup=True)
    assert (report.refused_jobs, report.removed_jobs) == (1, 0)
