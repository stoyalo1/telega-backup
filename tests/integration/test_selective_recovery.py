"""Verify authenticated browsing and selective extraction with synthetic snapshots."""

import errno
import json
import os
import random
import stat
import tarfile
from dataclasses import replace
from io import BytesIO
from uuid import uuid4

import pytest
from test_safe_recovery import _open_store, _options, _signed_tar, _tar
from test_streaming_snapshot import _manager, _run
from test_streaming_snapshot import capture as capture

from telega_backup import storage
from telega_backup.archive_selection import ArchiveContents, ArchiveSelection
from telega_backup.manifests import ComponentId, ComponentManifest, SourceMetadata
from telega_backup.recovery import browse_archive, plan_recovery, restore_snapshot
from telega_backup.safe_tar import ArchiveEntry, ArchiveEntryKind
from telega_backup.snapshot import _integrity
from telega_backup.storage import StorageJob
from telega_backup.storage_provider import (
    AlreadyExists,
    IntegrityError,
    ObjectNotFound,
    ResourceLimitExceeded,
    TransferCancelled,
    TransferState,
    UnsafeStoragePath,
)


def _browse(reader, capture, **overrides):
    options = _options(capture)
    del options["storage"]
    return browse_archive(
        reader, reader.index.archives[0].archive_id, **(options | overrides)
    )


def test_authenticated_browse_search_and_mixed_selection(capture, tmp_path):
    source = capture.source
    school = source / "nested/subdirectory/日本語.txt"
    school.write_bytes(b"nested fixture")
    school.chmod(0o640)
    empty = source / "nested/空"
    empty.mkdir()
    chosen = source / "résumé.txt"
    mtime = 1_710_123_456_123_456_789
    os.utime(chosen, ns=(mtime, mtime))
    snapshot = tmp_path / "snapshot"
    capture.create(snapshot, part_size=8192, storage=_manager())
    output = tmp_path / "alternative"
    output.mkdir(mode=0o700)
    scratch = tmp_path / "scratch"
    scratch.mkdir(mode=0o700)
    options = _options(capture, storage=_manager(staging_directory=scratch))

    with _open_store(tmp_path, snapshot, capture) as reader:
        events = []
        contents = _browse(reader, capture, progress=events.append)
        assert events[-1].state is TransferState.COMPLETE
        assert events[-1].bytes_processed == contents.ciphertext_bytes_processed > 0
        assert {item.path for item in contents.children("nested")} == {
            "nested/subdirectory",
            "nested/空",
        }
        assert [item.path for item in contents.search("RÉSUMÉ.TXT")] == ["résumé.txt"]
        assert not list(contents.search("RÉSUMÉ.TXT", case_sensitive=True))
        assert [
            item.path for item in contents.search("subdirectory/日本", by="path")
        ] == ["nested/subdirectory/日本語.txt"]
        assert not list(contents.search("subdirectory/日本"))
        assert not any(scratch.iterdir())

        individual = ArchiveSelection(contents, ("résumé.txt",))
        target = output / "single"
        preview = plan_recovery(reader, target, selections=(individual,), **options)
        assert not preview.issues and not target.exists() and not any(scratch.iterdir())
        assert preview.estimated_ciphertext_bytes == contents.ciphertext_bytes_processed
        assert preview.selected_logical_bytes == chosen.stat().st_size
        assert preview.estimated_extraction_bytes == chosen.stat().st_size
        assert preview.estimated_download_bytes > preview.estimated_extraction_bytes
        assert json.loads(preview.to_json())["archive_selections"][0][
            "requested_paths"
        ] == ["résumé.txt"]
        assert "résumé.txt" in preview.to_text()
        progress = []
        visible = []

        def update(event):
            progress.append(event)
            visible.append(target.is_dir())

        result = restore_snapshot(
            reader, target, selections=(individual,), progress=update, **options
        )
        (root,) = result.paths
        assert sorted(item.name for item in root.iterdir()) == ["résumé.txt"]
        assert (root / chosen.name).read_bytes() == chosen.read_bytes()
        assert (root / chosen.name).stat().st_mtime_ns == mtime
        assert result.ciphertext_bytes_processed == contents.ciphertext_bytes_processed
        assert (
            result.allocated_tree_bytes >= (root / chosen.name).stat().st_blocks * 512
        )
        assert [item.bytes_processed for item in progress] == sorted(
            item.bytes_processed for item in progress
        )
        assert [item.state for item in progress[-2:]] == [
            TransferState.VERIFIED,
            TransferState.COMPLETE,
        ]
        assert visible[-1] and not any(visible[:-1])

        mixed = ArchiveSelection(
            contents, ("./nested/", "empty-directory", "binary.bin", "./binary.bin")
        )
        (root,) = restore_snapshot(
            reader, output / "mixed", selections=(mixed,), **options
        ).paths
        assert (root / school.relative_to(source)).read_bytes() == school.read_bytes()
        assert stat.S_IMODE((root / school.relative_to(source)).stat().st_mode) == 0o640
        assert (root / "nested/subdirectory/example.txt").is_file()
        assert (root / "nested/空").is_dir() and (root / "empty-directory").is_dir()
        assert not (root / "stream.bin").exists()
        assert (root / "binary.bin").read_bytes() == b"\x00\xff\x10\x80"


def test_selection_crosses_archives_without_reading_unselected_objects(
    capture, tmp_path
):
    others = []
    for name in ("extra", "outside-selection"):
        source = tmp_path / name
        source.mkdir()
        (source / "data").write_bytes(os.fsencode(name))
        others.append(
            ComponentManifest(
                ComponentId(uuid4()), "application", SourceMetadata(str(source)), ()
            )
        )
    capture = replace(
        capture,
        draft=replace(capture.draft, components=(*capture.draft.components, *others)),
    )
    snapshot = tmp_path / "snapshot"
    capture.create(snapshot, storage=_manager())
    with _open_store(tmp_path, snapshot, capture) as reader:
        one = _browse(reader, capture)
        browse_options = _options(capture)
        del browse_options["storage"]
        two = browse_archive(
            reader, reader.index.archives[1].archive_id, **browse_options
        )
        selections = (
            ArchiveSelection(one, ("binary.bin",)),
            ArchiveSelection(two, ("data",)),
        )
        result = restore_snapshot(
            reader, tmp_path / "out", selections=selections, **_options(capture)
        )
        assert len(result.paths) == 2
        assert (
            result.ciphertext_bytes_processed
            == one.ciphertext_bytes_processed + two.ciphertext_bytes_processed
        )
        assert (result.paths[1] / "data").read_bytes() == b"extra"
        absent = {part.part_id for part in reader.index.archives[2].parts}
        assert absent.isdisjoint(
            item.object_id for item in result.plan.required_objects
        )


def test_hardlink_chain_and_symlink_selection(capture, tmp_path):
    data = bytes(128 * 1024)
    payload = _tar(
        ("source", tarfile.DIRTYPE, ""),
        ("source/data", tarfile.REGTYPE, data),
        ("intermediate", tarfile.LNKTYPE, "source/data"),
        ("selected", tarfile.DIRTYPE, ""),
        ("selected/alias", tarfile.LNKTYPE, "intermediate"),
        ("selected/link", tarfile.SYMTYPE, "alias"),
        ("skip", tarfile.REGTYPE, b"unselected"),
        ("dangling", tarfile.SYMTYPE, "skip"),
    )
    snapshot = _signed_tar(tmp_path, capture, payload)
    options = _options(capture, storage=_manager(maximum_staging_bytes=196_608))
    with _open_store(tmp_path, snapshot, capture) as reader:
        contents = _browse(reader, capture)
        [alias] = contents.search("alias", by="filename")
        assert (
            alias.kind is ArchiveEntryKind.HARDLINK
            and alias.link_target == "source/data"
        )
        selections = (ArchiveSelection(contents, ("selected", "dangling")),)
        preview = plan_recovery(
            reader, tmp_path / "out", selections=selections, **options
        )
        assert preview.archive_selections[0].hardlink_dependencies == ("source/data",)
        assert (
            preview.estimated_extraction_bytes
            == preview.selected_logical_bytes
            == len(data)
        )
        assert any("dangling" in warning for warning in preview.warnings)
        result = restore_snapshot(
            reader, tmp_path / "out", selections=selections, **options
        )
        (root,) = result.paths
        assert (root / "selected/alias").samefile(root / "source/data")
        assert (root / "selected/alias").read_bytes() == data
        assert (root / "selected/link").readlink().as_posix() == "alias"
        assert (root / "dangling").is_symlink() and not (root / "dangling").exists()
        assert not (root / "intermediate").exists() and not (root / "skip").exists()
        assert result.allocated_tree_bytes < 2 * len(data)


def test_sparse_logical_data_and_allocated_space_are_distinct(capture, tmp_path):
    sparse = capture.source / "holes.bin"
    with sparse.open("wb") as file:
        file.write(b"start")
        file.seek(32 * 1024 * 1024)
        file.write(b"end")
    snapshot = tmp_path / "snapshot"
    capture.create(snapshot, storage=_manager())
    options = _options(capture, storage=_manager(maximum_staging_bytes=128 * 1024))
    with _open_store(tmp_path, snapshot, capture) as reader:
        contents = _browse(reader, capture)
        selection = ArchiveSelection(contents, (sparse.name,))
        result = restore_snapshot(
            reader, tmp_path / "out", selections=(selection,), **options
        )
        assert result.plan.selected_logical_bytes == sparse.stat().st_size
        assert 0 < result.plan.estimated_extraction_bytes < 64 * 1024
        assert result.allocated_tree_bytes < result.plan.selected_logical_bytes
        recovered = result.paths[0] / sparse.name
        assert recovered.stat().st_size == sparse.stat().st_size
        assert recovered.stat().st_blocks <= sparse.stat().st_blocks * 2
        with recovered.open("rb") as file:
            assert file.read(5) == b"start"
            file.seek(-3, os.SEEK_END)
            assert file.read() == b"end"


@pytest.mark.parametrize(
    "paths,error",
    [
        (("../outside",), UnsafeStoragePath),
        (("/absolute",), UnsafeStoragePath),
        (("nested/../binary.bin",), UnsafeStoragePath),
        (("nul\x00byte",), UnsafeStoragePath),
        (("missing",), ObjectNotFound),
        (("relative-link/example.txt",), ObjectNotFound),
        ((), ObjectNotFound),
    ],
)
def test_selection_paths_fail_closed(capture, tmp_path, paths, error):
    snapshot = tmp_path / "snapshot"
    capture.create(snapshot, storage=_manager())
    with _open_store(tmp_path, snapshot, capture) as reader:
        selection = ArchiveSelection(_browse(reader, capture), paths)
        output = tmp_path / "out"
        with pytest.raises(error):
            plan_recovery(reader, output, selections=(selection,), **_options(capture))
        with pytest.raises(error):
            restore_snapshot(
                reader, output, selections=(selection,), **_options(capture)
            )
        assert not output.exists()


def test_browse_and_restore_reject_wrong_trust_or_stale_listing(capture, tmp_path):
    snapshot = tmp_path / "snapshot"
    capture.create(snapshot, storage=_manager())
    with _open_store(tmp_path, snapshot, capture) as reader:
        replacement = tmp_path / "unrelated-age"
        _run("age-keygen", "-o", replacement)
        with pytest.raises(IntegrityError):
            _browse(reader, capture, identity_file=replacement)
        signer, public = tmp_path / "unrelated-signer", tmp_path / "unrelated-pub"
        _run("minisign", "-G", "-W", "-s", signer, "-p", public)
        with pytest.raises(IntegrityError):
            _browse(reader, capture, trusted_keys=(public,))
        contents = _browse(reader, capture)
        invalid = replace(contents, signed_index_sha256="0" * 64)
        with pytest.raises(IntegrityError, match="different authenticated archive"):
            restore_snapshot(
                reader,
                tmp_path / "out",
                selections=(ArchiveSelection(invalid, ("binary.bin",)),),
                **_options(capture),
            )
        metadata = tuple(
            replace(item, mtime_ns=item.mtime_ns + 1)
            if item.path == "binary.bin"
            else item
            for item in contents.entries
        )
        invalid = replace(contents, entries=metadata)
        with pytest.raises(IntegrityError, match="differs from the browsing results"):
            restore_snapshot(
                reader,
                tmp_path / "out",
                selections=(ArchiveSelection(invalid, ("binary.bin",)),),
                **_options(capture),
            )
        assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("failure", ["malicious", "duplicate", "late-age"])
def test_validate_unselected_entries_and_authenticate_the_tail(
    capture, tmp_path, monkeypatch, failure
):
    selected = b"only selected material"
    large = random.Random(1205).randbytes(768 * 1024)
    members = [
        ("selected", tarfile.REGTYPE, selected),
        ("other", tarfile.REGTYPE, large),
    ]
    if failure == "malicious":
        members.append(("../outside", tarfile.REGTYPE, b"other"))
    elif failure == "duplicate":
        members.append(("./other", tarfile.REGTYPE, b"duplicate"))
    snapshot = _signed_tar(
        tmp_path, capture, _tar(*members), bad_tag=failure == "late-age"
    )
    writes = []
    original_write = StorageJob.write

    def observe(job, stream, block):
        writes.append(len(block))
        return original_write(job, stream, block)

    with _open_store(tmp_path, snapshot, capture) as reader:
        browse_events = []
        with pytest.raises(IntegrityError):
            _browse(reader, capture, progress=browse_events.append)
        assert browse_events[-1].state is TransferState.FAILED
        # Even a forged browsing result with the correct signed index binding cannot publish.
        archive = reader.index.archives[0]
        invented = ArchiveContents(
            reader.index.identity,
            archive.component_id,
            archive.archive_id,
            _integrity(reader.envelope.index).sha256,
            archive.ciphertext.size_bytes,
            tuple(
                ArchiveEntry(
                    name, ArchiveEntryKind.FILE, len(data), len(data), 0o644, 0
                )
                for name, _, data in members[:2]
            ),
        )
        monkeypatch.setattr(StorageJob, "write", observe)
        events = []
        error = {
            "malicious": "escaping TAR",
            "duplicate": "Duplicate or conflicting",
            "late-age": "age decryption failed",
        }[failure]
        output = tmp_path / "out"
        with pytest.raises(IntegrityError, match=error):
            restore_snapshot(
                reader,
                output,
                selections=(ArchiveSelection(invented, ("selected",)),),
                progress=events.append,
                **_options(capture),
            )
        assert sum(writes) == len(selected)
        assert not output.exists() and events[-1].state is TransferState.FAILED
        assert _manager().inspect(tmp_path).abandoned_jobs == 0


@pytest.mark.parametrize("failure", ["existing", "cancel", "enospc"])
def test_selective_recovery_destination_and_failure_semantics(
    capture, tmp_path, monkeypatch, failure
):
    snapshot = tmp_path / "snapshot"
    capture.create(snapshot, part_size=4096, storage=_manager())
    with _open_store(tmp_path, snapshot, capture) as reader:
        selections = (ArchiveSelection(_browse(reader, capture), ("stream.bin",)),)
        target = tmp_path / "out"
        events = []
        cancelled = False

        def update(event):
            nonlocal cancelled
            events.append(event)
            if failure == "cancel" and event.bytes_processed > 12_000:
                cancelled = True

        if failure == "existing":
            target.write_bytes(b"keep")
            assert plan_recovery(
                reader, target, selections=selections, **_options(capture)
            ).existing_destination
        elif failure == "enospc":

            def exhausted(*_args):
                raise OSError(errno.ENOSPC, "Injected disk exhaustion")

            monkeypatch.setattr(StorageJob, "write", exhausted)
        error = {
            "existing": AlreadyExists,
            "cancel": TransferCancelled,
            "enospc": ResourceLimitExceeded,
        }[failure]
        with pytest.raises(error):
            restore_snapshot(
                reader,
                target,
                selections=selections,
                progress=update,
                cancelled=lambda: cancelled,
                **_options(capture),
            )
        if failure == "existing":
            assert target.read_bytes() == b"keep" and not events
        else:
            assert not target.exists()
            assert events[-1].state is (
                TransferState.CANCELLED if failure == "cancel" else TransferState.FAILED
            )
            assert _manager().inspect(tmp_path).abandoned_jobs == 0


def test_failed_publication_preserves_marker_for_restrictive_extracted_directory(
    capture, tmp_path, monkeypatch
):
    buffer = BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        restricted = tarfile.TarInfo("restricted")
        restricted.type, restricted.mode = tarfile.DIRTYPE, 0o500
        archive.addfile(restricted)
        child = tarfile.TarInfo("restricted/child")
        child.size = 1
        archive.addfile(child, BytesIO(b"x"))
    snapshot = _signed_tar(tmp_path, capture, buffer.getvalue())
    scratch = tmp_path / "scratch"
    scratch.mkdir(mode=0o700)
    manager = _manager(staging_directory=scratch)
    output = tmp_path / "out"
    rename = storage.rename_noreplace

    def collide(source, old, parent, new):
        output.write_bytes(b"preserve")
        rename(source, old, parent, new)

    with _open_store(tmp_path, snapshot, capture) as reader:
        selection = ArchiveSelection(_browse(reader, capture), ("restricted",))
        monkeypatch.setattr(storage, "rename_noreplace", collide)
        with pytest.raises(AlreadyExists):
            restore_snapshot(
                reader,
                output,
                selections=(selection,),
                **_options(capture, storage=manager),
            )
    assert output.read_bytes() == b"preserve"
    if os.geteuid() != 0:
        (job,) = tuple((scratch / ".telega-staging").glob("job-*"))
        assert (job / ".job").is_file()
        assert manager.inspect(tmp_path, cleanup=True).refused_jobs == 1
        # Make only the disposable fixture accessible so test cleanup can finish.
        (restricted_path,) = tuple((job / "payload").glob("*/*/restricted"))
        restricted_path.chmod(0o700)
        assert manager.inspect(tmp_path, cleanup=True).removed_jobs == 1
