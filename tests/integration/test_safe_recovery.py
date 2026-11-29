"""Exercise authenticated planning and safe recovery through signed version 1 storage."""

import errno
import hashlib
import json
import os
import random
import stat
import subprocess
import tarfile
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from io import BytesIO
from types import SimpleNamespace
from uuid import uuid4

import pytest
from test_streaming_snapshot import Capture, _manager, _run
from test_streaming_snapshot import capture as capture

from telega_backup import safe_tar, storage
from telega_backup.encrypted_archive import EncryptedArchive
from telega_backup.local_storage import LocalStorageProvider
from telega_backup.manifests import (
    ArchiveId,
    ArchiveIntegrity,
    ArchiveMetadata,
    BackupState,
    BackupTimestamps,
    ComponentDependency,
    ComponentId,
    ComponentManifest,
    ConsistencyGroup,
    ConsistencyGroupId,
    SnapshotId,
    SourceMetadata,
)
from telega_backup.recovery import plan_recovery, restore_snapshot
from telega_backup.snapshot import publish_snapshot
from telega_backup.snapshot_transfer import upload_snapshot
from telega_backup.storage import StorageJob
from telega_backup.storage_provider import (
    AlreadyExists,
    IntegrityError,
    ObjectNotFound,
    ProviderError,
    ResourceLimitExceeded,
    TransferCancelled,
    UnsafeStoragePath,
)


def _options(capture: Capture, **overrides):
    return {
        "expected_identity": capture.draft.identity,
        "identity_file": capture.identity,
        "trusted_keys": (capture.public,),
        "storage": _manager(buffer_size=8192),
        **overrides,
    }


@contextmanager
def _open_store(root, snapshot, capture):
    store = root / "store"
    store.mkdir(mode=0o700)
    provider = LocalStorageProvider(store, storage=_manager(buffer_size=8192))
    index = upload_snapshot(provider, snapshot, trusted_keys=(capture.public,))
    with provider.open_snapshot(
        index.identity, trusted_keys=(capture.public,)
    ) as reader:
        yield reader


def _tar(*members):
    output = BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, kind, value in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.uid, info.gid = os.geteuid(), os.getegid()
            if kind == tarfile.REGTYPE:
                info.size = len(value)
                archive.addfile(info, BytesIO(value))
            else:
                info.mode = 0o755
                info.linkname = value
                archive.addfile(info)
    return output.getvalue()


def _integrity(data: bytes) -> ArchiveIntegrity:
    return ArchiveIntegrity(len(data), hashlib.sha256(data).hexdigest())


def _filter(data, *args):
    return subprocess.run(
        args, input=data, capture_output=True, check=True, timeout=15
    ).stdout


def _signed_tar(root, capture, payload, *, bad_tag=False, bad_tar_hash=False):
    compressed = _filter(payload, "zstd", "-q", "-c")
    sealed = _filter(compressed, "age", "-r", capture.recipient)
    if bad_tag:
        sealed = sealed[:-1] + bytes([sealed[-1] ^ 1])
    content = root / "ciphertext"
    content.write_bytes(sealed)
    archived = datetime.now(UTC)
    payload_integrity = _integrity(payload)
    if bad_tar_hash:
        payload_integrity = replace(payload_integrity, sha256="0" * 64)
    archive = ArchiveMetadata(ArchiveId(uuid4()), archived, payload_integrity)
    completed = replace(
        capture.draft,
        state=BackupState.COMPLETED,
        timestamps=BackupTimestamps(capture.draft.timestamps.created_at, archived),
        components=(replace(capture.draft.components[0], archives=(archive,)),),
    )
    snapshot = root / "snapshot"
    publish_snapshot(
        completed,
        {archive.archive_id: (content, EncryptedArchive(archive, _integrity(sealed)))},
        snapshot,
        recipients=(capture.recipient,),
        signing_key=capture.signing,
        signing_public_key=capture.public,
        part_size=65_536,
    )
    return snapshot


def test_preview_group_dependency_closure_and_full_or_selected_restore(
    capture, tmp_path
):
    base = capture.draft.components[0]
    auxiliary, state, independent = (ComponentId(uuid4()) for _ in range(3))
    components = [base]
    for name, identifier in (
        ("aux", auxiliary),
        ("state", state),
        ("separate", independent),
    ):
        directory = tmp_path / name
        directory.mkdir()
        (directory / "data.bin").write_bytes(os.fsencode(name))
        components.append(
            ComponentManifest(
                identifier, "application", SourceMetadata(str(directory)), ()
            )
        )
    group = ConsistencyGroup(
        ConsistencyGroupId(uuid4()), (base.component_id, auxiliary)
    )
    draft = replace(
        capture.draft,
        components=tuple(components),
        consistency_groups=(group,),
        dependencies=(
            ComponentDependency(auxiliary, state),
            ComponentDependency(base.component_id, auxiliary),
        ),
    )
    capture = replace(capture, draft=draft)
    snapshot = tmp_path / "snapshot"
    capture.create(snapshot, part_size=4096, storage=_manager())
    output = tmp_path / "restore"
    with _open_store(tmp_path, snapshot, capture) as reader:
        before = set(tmp_path.iterdir())
        plan_only = SimpleNamespace(
            index=reader.index,
            envelope=reader.envelope,
            objects=reader.objects,
            download_object=lambda *_: pytest.fail(
                "The preview requested an archive part."
            ),
        )
        preview = plan_recovery(
            plan_only, output, group_ids=(group.group_id,), **_options(capture)
        )
        preview_json = json.loads(preview.to_json())
        assert set(tmp_path.iterdir()) == before
        assert {base.component_id, auxiliary, state} == set(preview.component_ids)
        assert len(preview.dependencies) == 2
        assert preview_json["snapshot"] == draft.identity.to_dict()
        assert preview_json["estimated_download_bytes"] == sum(
            obj.integrity.size_bytes for obj in preview.required_objects
        )
        assert (
            preview_json["estimated_extraction_bytes"] > 0
            and preview_json["available_bytes"] > 0
        )
        assert (
            preview_json["required_permissions"]
            and preview_json["unsupported_metadata_or_features"]
        )
        assert str(group.group_id) in preview.to_text()
        assert str(capture.source) not in preview.to_json()
        grouped = restore_snapshot(
            reader,
            tmp_path / "grouped",
            group_ids=(group.group_id,),
            **_options(capture),
        )
        assert set(grouped.plan.component_ids) == set(preview.component_ids)
        selected = restore_snapshot(
            reader, output, component_ids=(base.component_id,), **_options(capture)
        )
        assert len(selected.paths) == 3 and not (output / str(independent)).exists()
        full = restore_snapshot(reader, tmp_path / "full", **_options(capture))
        assert len(full.paths) == 4
        by_component = {path.parent.name: path for path in full.paths}
        assert (by_component[str(independent)] / "data.bin").read_bytes() == b"separate"
        assert (by_component[str(base.component_id)] / "binary.bin").read_bytes() == (
            capture.source / "binary.bin"
        ).read_bytes()
        with pytest.raises(ObjectNotFound):
            plan_recovery(
                reader,
                output,
                group_ids=(ConsistencyGroupId(uuid4()),),
                **_options(capture),
            )


@pytest.mark.parametrize("extension", ["duplicate-pax", "post-end-data"])
def test_rejects_ambiguous_archive_framing(capture, tmp_path, extension):
    raw = _tar(("ordinary", tarfile.REGTYPE, b"private fixture"))
    if extension == "duplicate-pax":
        payload = b"10 path=a\n10 path=b\n"
        header = tarfile.TarInfo("PaxHeader")
        header.type, header.size = tarfile.XHDTYPE, len(payload)
        raw = header.tobuf() + payload + bytes(-len(payload) % 512) + raw
    else:
        raw += b"another archive"
    snapshot = _signed_tar(tmp_path, capture, raw)
    with (
        _open_store(tmp_path, snapshot, capture) as reader,
        pytest.raises(IntegrityError),
    ):
        restore_snapshot(reader, tmp_path / "out", **_options(capture))
    assert not (tmp_path / "out").exists()


def test_current_pax_links_sparse_permissions_and_modification_times(capture, tmp_path):
    fixture = capture.source
    sparse = fixture / "sparse.bin"
    with sparse.open("wb") as output:
        output.write(b"start")
        output.seek(16 * 1024 * 1024)
        output.write(b"end")
    xattrs = True
    try:
        os.setxattr(fixture / "binary.bin", "user.recovery", b"\0value\n")
    except OSError as error:
        if error.errno != errno.ENOTSUP:
            raise
        xattrs = False
    mode = 0o550
    (fixture / "nested").chmod(mode)
    nanos = 1_700_000_012_123_456_789
    os.utime(fixture / "nested", ns=(nanos, nanos))
    snapshot = tmp_path / "snapshot"
    capture.create(snapshot, storage=_manager(), part_size=4096)
    with _open_store(tmp_path, snapshot, capture) as reader:
        restored = restore_snapshot(
            reader, tmp_path / "out", **_options(capture)
        ).paths[0]
    assert stat.S_IMODE((restored / "nested").stat().st_mode) == mode
    assert (restored / "nested").stat().st_mtime_ns == nanos
    assert os.path.samefile(restored / "hardlink", restored / "binary.bin")
    assert os.stat(restored / "binary.bin").st_uid == os.geteuid()
    for path in fixture.rglob("*"):
        if path.is_symlink():
            assert (restored / path.relative_to(fixture)).readlink() == path.readlink()
    if xattrs:
        assert os.getxattr(restored / "binary.bin", "user.recovery") == b"\0value\n"
    recovered_sparse = restored / sparse.name
    assert recovered_sparse.stat().st_size == sparse.stat().st_size
    assert recovered_sparse.stat().st_blocks <= sparse.stat().st_blocks * 2
    with recovered_sparse.open("rb") as restored_file:
        assert restored_file.read(5) == b"start"
        restored_file.seek(-3, os.SEEK_END)
        assert restored_file.read() == b"end"


@pytest.mark.parametrize(
    "malicious",
    [
        (("/absolute", tarfile.REGTYPE, b"content"),),
        (("../escape", tarfile.REGTYPE, b"content"),),
        (("link", tarfile.SYMTYPE, "../escape"),),
        (("link", tarfile.SYMTYPE, "/escape"),),
        (
            ("link", tarfile.SYMTYPE, "contained"),
            ("link/file", tarfile.REGTYPE, b"evasion"),
        ),
        (("a", tarfile.REGTYPE, b"first"), ("./a", tarfile.REGTYPE, b"second")),
        (("a", tarfile.DIRTYPE, ""), ("a", tarfile.REGTYPE, b"conflict")),
        (("link", tarfile.LNKTYPE, "missing"),),
        (("link", tarfile.LNKTYPE, "../escape"),),
        (("target", tarfile.SYMTYPE, "inside"), ("alias", tarfile.LNKTYPE, "target")),
        (("device", tarfile.CHRTYPE, ""),),
        (("pipe", tarfile.FIFOTYPE, ""),),
        (("a" * 90 + "/" + "b" * 90 + "/../escape", tarfile.REGTYPE, b"pax"),),
    ],
)
def test_signed_unsafe_entries_fail_closed(capture, tmp_path, malicious):
    snapshot = _signed_tar(tmp_path, capture, _tar(*malicious))
    with _open_store(tmp_path, snapshot, capture) as reader:
        output = tmp_path / "out"
        with pytest.raises(IntegrityError):
            restore_snapshot(reader, output, **_options(capture))
        assert not output.exists()
        assert _manager().inspect(tmp_path).abandoned_jobs == 0


@pytest.mark.parametrize("replacement", ["directory", "hardlink", "symlink-metadata"])
def test_substituted_entries_do_not_touch_external_data(
    capture, tmp_path, monkeypatch, replacement
):
    external = tmp_path / "external"
    external.mkdir()
    original = external / "file"
    original.write_bytes(b"preserve")
    mtime = original.stat().st_mtime_ns
    if replacement == "directory":
        members = (
            ("entry", tarfile.DIRTYPE, ""),
            ("entry/file", tarfile.REGTYPE, b"bad"),
        )
    elif replacement == "hardlink":
        members = (
            ("entry", tarfile.REGTYPE, b"small"),
            ("alias", tarfile.LNKTYPE, "entry"),
        )
    else:
        members = (("entry", tarfile.SYMTYPE, "safe-relative-target"),)
    snapshot = _signed_tar(tmp_path, capture, _tar(*members))
    write_member = safe_tar.ExtractionTree._member

    def substitute(self, member, pax, stream, root, job, cancelled):
        write_member(self, member, pax, stream, root, job, cancelled)
        if member.name == "entry":
            os.rename("entry", "displaced", src_dir_fd=root, dst_dir_fd=root)
            if replacement == "directory":
                os.symlink(external, "entry", dir_fd=root)
            else:
                os.link(original, "entry", dst_dir_fd=root)

    if replacement == "symlink-metadata":
        symlink = os.symlink

        def substitute_after_creation(target, path, *, dir_fd):
            symlink(target, path, dir_fd=dir_fd)
            os.unlink(path, dir_fd=dir_fd)
            os.link(original, path, dst_dir_fd=dir_fd)

        monkeypatch.setattr(os, "symlink", substitute_after_creation)
    else:
        monkeypatch.setattr(safe_tar.ExtractionTree, "_member", substitute)
    with (
        _open_store(tmp_path, snapshot, capture) as reader,
        pytest.raises(ProviderError),
    ):
        restore_snapshot(reader, tmp_path / "out", **_options(capture))
    assert original.read_bytes() == b"preserve"
    assert original.stat().st_mtime_ns == mtime
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    "failure",
    [
        "late-auth",
        "protected-tar-hash",
        "short-provider",
        "corrupt-provider",
        "wrong-key",
        "wrong-snapshot",
        "wrong-signer",
    ],
)
def test_authentication_failures_discard_staging(
    capture, tmp_path, monkeypatch, failure
):
    data = random.Random(98523).randbytes(512 * 1024)
    snapshot = _signed_tar(
        tmp_path,
        capture,
        _tar(("first", tarfile.REGTYPE, b"early"), ("body", tarfile.REGTYPE, data)),
        bad_tag=failure == "late-auth",
        bad_tar_hash=failure == "protected-tar-hash",
    )
    attempts = []
    write = StorageJob.write

    def record(self, stream, block):
        attempts.append(len(block))
        return write(self, stream, block)

    with _open_store(tmp_path, snapshot, capture) as reader:
        monkeypatch.setattr(StorageJob, "write", record)
        opts = _options(capture)
        if failure == "wrong-key":
            replacement = tmp_path / "unrelated-identity"
            _run("age-keygen", "-o", replacement)
            opts["identity_file"] = replacement
        elif failure == "wrong-snapshot":
            opts["expected_identity"] = replace(
                capture.draft.identity, snapshot_id=SnapshotId(uuid4())
            )
        elif failure == "wrong-signer":
            unrelated_signer, unrelated_public = (
                tmp_path / "other-signing",
                tmp_path / "other-public",
            )
            _run("minisign", "-G", "-W", "-s", unrelated_signer, "-p", unrelated_public)
            opts["trusted_keys"] = (unrelated_public,)
        elif failure in {"short-provider", "corrupt-provider"}:
            download = reader.download_object

            @contextmanager
            def alter(identifier):
                with download(identifier) as blocks:
                    chunk = next(blocks)
                    changed = (
                        chunk[1:]
                        if failure == "short-provider"
                        else bytes([chunk[0] ^ 1]) + chunk[1:]
                    )

                    def read():
                        yield changed
                        yield from blocks

                    yield read()

            monkeypatch.setattr(reader, "download_object", alter)
        output = tmp_path / "out"
        with pytest.raises(IntegrityError):
            restore_snapshot(reader, output, **opts)
        if failure in {"late-auth", "protected-tar-hash"}:
            assert sum(attempts) > 100_000
        elif failure in {"wrong-key", "wrong-snapshot", "wrong-signer"}:
            assert not attempts
        assert not output.exists()
        assert _manager().inspect(tmp_path).abandoned_jobs == 0


@pytest.mark.parametrize("failure", ["cancelled", "disk", "cap"])
def test_storage_failure_and_cancellation_leave_no_partial_output(
    capture, tmp_path, monkeypatch, failure
):
    snapshot = tmp_path / "snapshot"
    capture.create(snapshot, storage=_manager())
    cancelled = False
    with _open_store(tmp_path, snapshot, capture) as reader:
        write = storage._write_all

        def interrupt(stream, data):
            nonlocal cancelled
            if failure == "disk":
                raise OSError(errno.ENOSPC, "Injected disk exhaustion")
            write(stream, data)
            cancelled = failure == "cancelled"

        if failure != "cap":
            monkeypatch.setattr(storage, "_write_all", interrupt)
        manager = _manager(maximum_staging_bytes=32_768 if failure == "cap" else None)
        output = tmp_path / "out"
        error = TransferCancelled if failure == "cancelled" else ResourceLimitExceeded
        with pytest.raises(error):
            restore_snapshot(
                reader,
                output,
                cancelled=lambda: cancelled,
                **_options(capture, storage=manager),
            )
        assert not output.exists()
        assert manager.inspect(tmp_path).abandoned_jobs == 0


def test_conflicts_protected_provider_and_source_and_racing_destination(
    capture, tmp_path, monkeypatch
):
    snapshot = tmp_path / "snapshot"
    capture.create(snapshot, storage=_manager())
    existing = tmp_path / "existing"
    existing.symlink_to(tmp_path / "missing")
    output = tmp_path / "racing"
    with _open_store(tmp_path, snapshot, capture) as reader:
        preview = plan_recovery(reader, existing, **_options(capture))
        assert preview.existing_destination and preview.issues and existing.is_symlink()
        with pytest.raises(AlreadyExists):
            restore_snapshot(reader, existing, **_options(capture))
        for parent in (capture.source, tmp_path / "store"):
            preview = plan_recovery(reader, parent / "new", **_options(capture))
            assert preview.issues and not (parent / "new").exists()
            with pytest.raises(UnsafeStoragePath):
                restore_snapshot(reader, parent / "new", **_options(capture))

        rename = storage.rename_noreplace

        def collide(src, old, parent, new):
            output.write_bytes(b"existing user's contents")
            rename(src, old, parent, new)

        monkeypatch.setattr(storage, "rename_noreplace", collide)
        with pytest.raises(AlreadyExists):
            restore_snapshot(reader, output, **_options(capture))
        assert output.read_bytes() == b"existing user's contents"
