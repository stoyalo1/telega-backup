"""Exercise managed ciphertext capture, publication and portable recovery."""

import errno
import hashlib
import os
import random
import selectors
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from telega_backup import storage
from telega_backup.errors import ArchiveError, PublicationUncertain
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
    TransportIndex,
)
from telega_backup.portable_export import export_snapshot, import_snapshot
from telega_backup.snapshot import (
    reassemble_archive,
    recover_test_snapshot,
    verify_snapshot,
)
from telega_backup.snapshot_capture import CompletedPart, capture_snapshot
from telega_backup.storage import (
    DEFAULT_MINIMUM_FREE,
    StorageJob,
    StorageManager,
    StoragePolicy,
)


def _run(*args: str | Path) -> bytes:
    return subprocess.run(args, capture_output=True, check=True, timeout=15).stdout


@dataclass(frozen=True)
class Capture:
    source: Path
    draft: SnapshotManifest
    recipient: str
    identity: Path
    signing: Path
    public: Path

    def create(self, output: Path, **options) -> TransportIndex:
        return capture_snapshot(
            self.draft,
            output,
            recipients=(self.recipient,),
            signing_key=self.signing,
            signing_public_key=self.public,
            **options,
        )


@pytest.fixture
def capture(tmp_path: Path, synthetic_source: Path) -> Capture:
    for tool in ("tar", "zstd", "age", "age-keygen", "minisign", "jq"):
        if shutil.which(tool) is None:
            pytest.fail(f"Managed snapshot tests require {tool}.")
    keys = tmp_path / "disposable-keys"
    keys.mkdir(mode=0o700)
    identity, signing, public = (
        keys / name for name in ("identity", "signer", "public")
    )
    _run("age-keygen", "-o", identity)
    recipient = _run("age-keygen", "-y", identity).decode().strip()
    _run("minisign", "-G", "-W", "-s", signing, "-p", public)
    rng = random.Random(50921)
    (synthetic_source / "stream.bin").write_bytes(rng.randbytes(128 * 1024))
    (synthetic_source / "hardlink").hardlink_to(synthetic_source / "binary.bin")
    draft = SnapshotManifest(
        SnapshotIdentity(RepositoryId(uuid4()), ServerId(uuid4()), SnapshotId(uuid4())),
        BackupState.DRAFT,
        BackupTimestamps(datetime.now(UTC)),
        (
            ComponentManifest(
                ComponentId(uuid4()),
                "application",
                SourceMetadata(str(synthetic_source)),
                (),
            ),
        ),
    )
    return Capture(synthetic_source, draft, recipient, identity, signing, public)


def _manager(**options) -> StorageManager:
    return StorageManager(StoragePolicy(minimum_free_bytes=0, **options))


@pytest.mark.parametrize("part_size", [16_384, None])
def test_streaming_parts_and_recovery(
    capture: Capture, tmp_path: Path, part_size: int | None
) -> None:
    output = tmp_path / "snapshot"
    staging = tmp_path / "dedicated-scratch"
    staging.mkdir()
    manager = _manager(staging_directory=staging, buffer_size=4096)
    parts = []
    streamed = hashlib.sha256()

    def ready(event: CompletedPart) -> None:
        assert not output.exists()
        part = event.path.resolve(strict=True)
        assert part.is_relative_to(staging)
        assert stat.S_IMODE(part.stat().st_mode) == 0o600
        assert all(
            stat.S_IMODE(parent.stat().st_mode) == 0o700 for parent in part.parents[:5]
        )
        assert all(
            entry.name == ".job" or entry.suffix == ".part"
            for entry in part.parents[3].rglob("*")
            if entry.is_file()
        )
        ciphertext = part.read_bytes()
        assert event.part.integrity.sha256 == hashlib.sha256(ciphertext).hexdigest()
        assert event.part.integrity.size_bytes == len(ciphertext)
        streamed.update(ciphertext)
        parts.append(event.part)

    index = capture.create(output, part_size=part_size, storage=manager, on_part=ready)
    (archive,) = index.archives
    assert archive.parts == tuple(parts)
    assert archive.ciphertext.sha256 == streamed.hexdigest()
    assert archive.ciphertext.size_bytes == sum(
        part.integrity.size_bytes for part in parts
    )
    if part_size:
        assert len(parts) > 1
        assert all(part.integrity.size_bytes == part_size for part in parts[:-1])
        assert 0 < parts[-1].integrity.size_bytes <= part_size
    else:
        assert len(parts) == 1
    assert manager.inspect(tmp_path).abandoned_jobs == 0

    package = tmp_path / "portable.tar"
    restored_snapshot = tmp_path / "imported"
    trust = (capture.public,)
    assert (
        export_snapshot(output, package, trusted_keys=trust, storage=manager) == index
    )
    assert (
        import_snapshot(package, restored_snapshot, trusted_keys=trust, storage=manager)
        == index
    )
    assert (output / "transport.json.minisig").read_bytes() == (
        restored_snapshot / "transport.json.minisig"
    ).read_bytes()
    assert (
        reassemble_archive(
            restored_snapshot,
            archive.archive_id,
            tmp_path / "assembled.age",
            trusted_keys=trust,
            storage=manager,
        )
        == archive.ciphertext
    )
    (restored,) = recover_test_snapshot(
        restored_snapshot,
        tmp_path / "test-recovery",
        trusted_keys=trust,
        identity_file=capture.identity,
        expected_identity=index.identity,
    )

    format_docs = Path(__file__).resolve().parents[2] / "docs" / "backup-format.md"
    procedure = (
        format_docs.read_text()
        .split("```bash\n# Signed snapshot emergency recovery\n")[1]
        .split("```")[0]
    )
    manual = tmp_path / "independent"
    _run(
        "bash",
        "-c",
        procedure,
        "recover",
        restored_snapshot,
        capture.public,
        capture.identity,
        str(index.identity.snapshot_id),
        str(archive.archive_id),
        manual,
    )
    assert (manual / "payload.tar").read_bytes() == restored.read_bytes()
    extracted = tmp_path / "extracted"
    extracted.mkdir()
    _run(
        "tar",
        "--extract",
        "--acls",
        "--xattrs",
        "--same-permissions",
        "--file",
        restored,
        "--directory",
        extracted,
    )
    assert {p.relative_to(extracted) for p in extracted.rglob("*")} == {
        p.relative_to(capture.source) for p in capture.source.rglob("*")
    }
    for original in capture.source.rglob("*"):
        recovered = extracted / original.relative_to(capture.source)
        if original.is_symlink():
            assert os.readlink(recovered) == os.readlink(original)
        elif original.is_file():
            assert recovered.read_bytes() == original.read_bytes()
            assert recovered.stat().st_mode == original.stat().st_mode
            assert recovered.stat().st_mtime_ns == original.stat().st_mtime_ns
    assert (extracted / "hardlink").samefile(extracted / "binary.bin")


def test_staged_ciphertext_is_reverified_after_callback(
    capture: Capture, tmp_path: Path
) -> None:
    def tamper(event: CompletedPart) -> None:
        part = event.path.read_bytes()
        event.path.write_bytes(bytes([part[0] ^ 1]) + part[1:])

    with pytest.raises(ArchiveError, match="SHA-256 verification"):
        capture.create(tmp_path / "absent", storage=_manager(), on_part=tamper)
    assert not (tmp_path / "absent").exists()
    assert _manager().inspect(tmp_path).abandoned_jobs == 0


@pytest.mark.parametrize(
    "kind",
    ["signer-hardlink", "signer-symlink", "registered-hardlink", "changed-alias"],
)
def test_registered_secret_aliases_are_rejected(
    capture: Capture, tmp_path: Path, kind: str
) -> None:
    other = tmp_path / "synthetic-secret"
    other.write_bytes(b"private synthetic fixture")
    alias = capture.source / "disguised"
    callback: Callable[[CompletedPart], None] | None = None
    if kind == "signer-hardlink":
        alias.hardlink_to(capture.signing)
    elif kind == "signer-symlink":
        alias.symlink_to(capture.signing)
    elif kind == "registered-hardlink":
        alias.hardlink_to(other)
    else:

        def create_alias(event: CompletedPart) -> None:
            if event.part.index == 1:
                alias.hardlink_to(capture.signing)

        callback = create_alias
    with pytest.raises(ArchiveError, match="registered secret|capture") as failure:
        capture.create(
            tmp_path / "absent",
            part_size=8192,
            storage=_manager(),
            secret_paths=(other,),
            on_part=callback,
        )
    assert str(capture.signing) not in str(failure.value)
    assert not (tmp_path / "absent").exists()
    assert alias.exists()


def test_existing_output_and_capture_placement(
    capture: Capture, tmp_path: Path
) -> None:
    existing = tmp_path / "existing"
    existing.write_bytes(b"existing snapshot sentinel")
    with pytest.raises(ArchiveError, match="already exists"):
        capture.create(existing, storage=_manager())
    assert existing.read_bytes() == b"existing snapshot sentinel"
    with pytest.raises(ArchiveError, match="outside the source"):
        capture.create(capture.source / "recursive", storage=_manager())
    assert not (capture.source / ".telega-staging").exists()
    with pytest.raises(ArchiveError, match="outside the source"):
        capture.create(
            tmp_path / "otherwise-valid",
            storage=_manager(staging_directory=capture.source),
        )
    assert not (capture.source / ".telega-staging").exists()


@pytest.mark.parametrize("phase", ["data", "directory", "published"])
def test_sync_failure_states(
    capture: Capture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str
) -> None:
    output = tmp_path / "snapshot"
    fsync = os.fsync

    def fail(fd: int) -> None:
        path = Path(os.readlink(f"/proc/self/fd/{fd}"))
        if (
            (phase == "data" and path.suffix == ".part")
            or (phase == "directory" and path.name == "payload")
            or (phase == "published" and path == tmp_path and output.exists())
        ):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        fsync(fd)

    monkeypatch.setattr(os, "fsync", fail)
    expected = PublicationUncertain if phase == "published" else ArchiveError
    with pytest.raises(
        expected, match="uncertain" if phase == "published" else "Input/output error"
    ):
        capture.create(output, storage=_manager())
    if phase == "published":
        manifest = verify_snapshot(
            output, trusted_keys=(capture.public,), identity_file=capture.identity
        )
        assert manifest.state is BackupState.COMPLETED
    else:
        assert not output.exists()
    assert _manager().inspect(tmp_path, cleanup=True).abandoned_jobs == 0


@pytest.mark.parametrize("problem", [errno.ENOSPC, errno.EDQUOT])
def test_midstream_filesystem_errors_clean_up(
    capture: Capture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, problem: int
) -> None:
    write = StorageJob.write

    def fail_after_write(self: StorageJob, stream, data) -> None:
        write(self, stream, data)
        raise OSError(problem, os.strerror(problem), str(capture.signing))

    monkeypatch.setattr(StorageJob, "write", fail_after_write)
    with pytest.raises(ArchiveError, match=os.strerror(problem)) as error:
        capture.create(tmp_path / "snapshot", storage=_manager())
    assert str(capture.signing) not in str(error.value)
    assert not (tmp_path / "snapshot").exists()
    assert _manager().inspect(tmp_path, cleanup=True).abandoned_jobs == 0


def test_space_reserve_uses_user_blocks_and_rechecks_writes(
    capture: Capture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    space = os.fstatvfs
    reduced = False
    checked = []

    def reduced_space(fd: int):
        actual = space(fd)
        checked.append(Path(os.readlink(f"/proc/self/fd/{fd}")))
        return SimpleNamespace(
            f_bavail=0 if reduced else actual.f_bavail,
            f_bfree=actual.f_bfree,
            f_blocks=actual.f_blocks,
            f_frsize=actual.f_frsize,
            f_bsize=actual.f_bsize,
        )

    def consume(_event: CompletedPart) -> None:
        nonlocal reduced
        reduced = True

    monkeypatch.setattr(os, "fstatvfs", reduced_space)
    manager = StorageManager(StoragePolicy(minimum_free_bytes=1024))
    with pytest.raises(ArchiveError, match="available 0, reserve 1024"):
        capture.create(
            tmp_path / "snapshot", part_size=8192, storage=manager, on_part=consume
        )
    assert reduced
    assert tmp_path in checked
    assert not (tmp_path / "snapshot").exists()
    expected = max(
        DEFAULT_MINIMUM_FREE,
        (os.statvfs(tmp_path).f_blocks * os.statvfs(tmp_path).f_frsize + 19) // 20,
    )
    assert StorageManager().inspect(tmp_path).reserve_bytes == expected


def test_staging_cap_includes_markers_and_allocation(tmp_path: Path) -> None:
    manager = _manager(maximum_staging_bytes=32 * 1024)
    with pytest.raises(ArchiveError, match="maximum staging usage"):
        with manager.job(tmp_path / "output") as job:
            fd = os.open(job.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                job.write(stream, bytes(31 * 1024))
    assert not (tmp_path / "output").exists()
    assert manager.inspect(tmp_path).abandoned_jobs == 0


def test_destination_and_staging_base_cannot_be_inside_another_job(
    tmp_path: Path,
) -> None:
    manager = _manager()
    with manager.job(tmp_path / "ordinary") as job:
        private = job.path.parent.resolve(strict=True)
        with pytest.raises(ArchiveError, match="outside managed staging trees"):
            with manager.job(private / "payload"):
                pytest.fail("Published data could be mistaken for abandoned stage data")
        with pytest.raises(ArchiveError, match="outside managed staging trees"):
            with _manager(staging_directory=private).job(tmp_path / "elsewhere"):
                pytest.fail("A staging base could be placed inside another job")
        assert not job.path.exists()
    assert manager.inspect(tmp_path, cleanup=True).removed_jobs == 0


_PAUSED_CAPTURE = """
import sys
import time
from pathlib import Path
from telega_backup.manifests import SnapshotManifest
from telega_backup.snapshot_capture import capture_snapshot
from telega_backup.storage import StorageManager, StoragePolicy

draft, output, recipient, signing, public = sys.argv[1:]
def pause(_part):
    print("part ready", flush=True)
    time.sleep(30)

capture_snapshot(SnapshotManifest.from_json(Path(draft).read_text()), output,
                 recipients=(recipient,), signing_key=signing, signing_public_key=public,
                 part_size=16000, on_part=pause,
                 storage=StorageManager(StoragePolicy(minimum_free_bytes=0)))
"""


@pytest.mark.parametrize("unsafe", [False, True])
def test_killed_capture_cleanup_and_active_job_lock(
    capture: Capture, tmp_path: Path, unsafe: bool
) -> None:
    draft = tmp_path / "draft.json"
    draft.write_text(capture.draft.to_json())
    output = tmp_path / "snapshot"
    manager = _manager()
    with subprocess.Popen(
        (
            sys.executable,
            "-c",
            _PAUSED_CAPTURE,
            draft,
            output,
            capture.recipient,
            capture.signing,
            capture.public,
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={
            **os.environ,
            "PYTHONPATH": os.fspath(Path(__file__).resolve().parents[2] / "src"),
        },
    ) as child:
        try:
            assert child.stdout is not None
            with selectors.DefaultSelector() as readable:
                readable.register(child.stdout, selectors.EVENT_READ)
                assert readable.select(timeout=15), (
                    "Child failed to reach a completed part"
                )
            assert child.stdout.readline() == b"part ready\n"
            active = manager.inspect(tmp_path, cleanup=True)
            assert (active.active_jobs, active.removed_jobs) == (1, 0)
            with pytest.raises(ArchiveError, match="job limit"):
                capture.create(tmp_path / "concurrent", storage=manager)
        finally:
            child.kill()
            assert child.wait(timeout=10) == -9
    root = tmp_path / ".telega-staging"
    (staged,) = root.glob("job-*")
    unrecognized = root / "keep"
    unrecognized.write_bytes(b"unrelated user fixture")
    source = capture.source / "binary.bin"
    if unsafe:
        (staged / "payload" / "foreign-link").symlink_to(source)
        assert manager.inspect(tmp_path).refused_jobs == 1
    report = manager.inspect(tmp_path, cleanup=True)
    assert (report.active_jobs, report.abandoned_jobs, report.unknown_entries) == (
        0,
        1,
        1,
    )
    assert (report.removed_jobs, report.refused_jobs) == ((0, 1) if unsafe else (1, 0))
    assert staged.exists() == unsafe
    assert unrecognized.read_bytes() == b"unrelated user fixture"
    assert source.read_bytes() == b"\x00\xff\x10\x80"
    assert not output.exists()


def test_substituted_part_directory_cannot_redirect_writes(
    capture: Capture, tmp_path: Path
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()

    def substitute(event: CompletedPart) -> None:
        if event.part.index == 1:
            directory = event.path.resolve(strict=True).parent
            directory.rename(directory.with_name("moved"))
            directory.symlink_to(outside, target_is_directory=True)

    destination = tmp_path / "snapshot"
    with pytest.raises(ArchiveError):
        capture.create(
            destination, storage=_manager(), part_size=8192, on_part=substitute
        )
    assert list(outside.iterdir()) == []
    assert not destination.exists()
    assert _manager().inspect(tmp_path, cleanup=True).refused_jobs == 1


def test_destination_substitution_preserves_existing_directories(
    capture: Capture, tmp_path: Path
) -> None:
    destination = tmp_path / "destination"
    destination.mkdir()
    moved = tmp_path / "moved"

    def substitute(event: CompletedPart) -> None:
        if event.part.index == 1:
            destination.rename(moved)
            destination.mkdir()
            (destination / "sentinel").touch()

    with pytest.raises(ArchiveError, match="destination directory changed"):
        capture.create(
            destination / "snapshot",
            storage=_manager(),
            part_size=8192,
            on_part=substitute,
        )
    assert {path.name for path in destination.iterdir()} == {"sentinel"}
    assert not (moved / "snapshot").exists()
    assert _manager().inspect(moved).abandoned_jobs == 0


def test_cleanup_refuses_unexpected_mount(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = _manager()
    mount_id = storage._mount_id
    payload: Path | None = None

    def unexpected_mount(fd: int) -> int:
        path = Path(os.readlink(f"/proc/self/fd/{fd}"))
        identifier = mount_id(fd)
        return identifier + 1 if path == payload else identifier

    with pytest.raises(ArchiveError, match="filesystem boundary"):
        with manager.job(tmp_path / "output") as job:
            job.path.mkdir(mode=0o700)
            payload = job.path.resolve(strict=True)
            monkeypatch.setattr(storage, "_mount_id", unexpected_mount)
    assert payload is not None and payload.exists()
    report = manager.inspect(tmp_path, cleanup=True)
    assert (report.abandoned_jobs, report.refused_jobs, report.removed_jobs) == (
        1,
        1,
        0,
    )
    assert payload.exists()
    monkeypatch.setattr(storage, "_mount_id", mount_id)
    assert manager.inspect(tmp_path, cleanup=True).removed_jobs == 1


@pytest.mark.parametrize("tool", ["zstd", "age"])
def test_streaming_subprocess_failure(
    capture: Capture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tool: str
) -> None:
    utilities = tmp_path / "utilities"
    utilities.mkdir()
    substitute = utilities / tool
    substitute.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdin.buffer.read()\nsys.stdout.buffer.write(bytes(4096))\nraise SystemExit(43)\n"
    )
    substitute.chmod(0o700)
    monkeypatch.setenv("PATH", str(utilities) + os.pathsep + os.environ["PATH"])
    manager = _manager()
    with pytest.raises(
        ArchiveError,
        match=r"(?:Zstandard compression|age encryption) failed \(exit status 43\)",
    ):
        capture.create(tmp_path / "snapshot", storage=manager, part_size=128)
    assert not (tmp_path / "snapshot").exists()
    assert manager.inspect(tmp_path).abandoned_jobs == 0
