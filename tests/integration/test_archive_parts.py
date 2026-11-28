"""Byte boundaries and transaction failures for storage-independent splitting."""

import errno
import hashlib
import os
from pathlib import Path
from typing import BinaryIO
from uuid import uuid4

import pytest

from telega_backup import archive_parts
from telega_backup.archive import ArchiveError
from telega_backup.archive_parts import DEFAULT_PART_SIZE, split_archive
from telega_backup.manifests import ArchiveId, ComponentId


@pytest.mark.parametrize(
    ("limit", "sizes"),
    [
        (DEFAULT_PART_SIZE, [12]),
        (None, [12]),
        (12, [12]),
        (4, [4, 4, 4]),
        (5, [5, 5, 2]),
        (1, [1] * 12),
    ],
)
def test_part_boundaries(tmp_path: Path, limit: int | None, sizes: list[int]) -> None:
    assert DEFAULT_PART_SIZE == 1_900_000_000
    original = b"opaque bytes"
    source = tmp_path / "original.age"
    source.write_bytes(original)
    output = tmp_path / "parts"
    record = split_archive(
        source,
        output,
        component_id=ComponentId(uuid4()),
        archive_id=ArchiveId(uuid4()),
        part_size=limit,
    )
    assert record.ciphertext.sha256 == hashlib.sha256(original).hexdigest()
    assert record.ciphertext.size_bytes == len(original)
    assert [part.index for part in record.parts] == list(range(1, len(sizes) + 1))
    assert [part.integrity.size_bytes for part in record.parts] == sizes
    assert len({part.part_id for part in record.parts}) == len(sizes)
    data = b""
    for part in record.parts:
        piece = (output / f"{part.part_id}.part").read_bytes()
        assert hashlib.sha256(piece).hexdigest() == part.integrity.sha256
        data += piece
    assert data == original == source.read_bytes()


def _split(source: Path, output: Path, *, cancelled=None) -> None:
    split_archive(
        source,
        output,
        component_id=ComponentId(uuid4()),
        archive_id=ArchiveId(uuid4()),
        part_size=4,
        cancelled=cancelled,
    )


def _assert_unpublished(output: Path) -> None:
    assert not output.exists()
    assert not list(output.parent.glob(".telega-backup-*"))


def test_split_rejects_source_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "unstable.age"
    source.write_bytes(b"original demo bytes")
    output = tmp_path / "parts"
    sync = archive_parts._sync_file

    def change(stream: BinaryIO) -> None:
        sync(stream)
        with source.open("r+b") as original:
            original.write(b"changed!")

    monkeypatch.setattr(archive_parts, "_sync_file", change)
    with pytest.raises(ArchiveError, match="changed during splitting"):
        _split(source, output)
    assert source.exists()
    _assert_unpublished(output)


@pytest.mark.parametrize("interrupted", [False, True])
def test_split_discards_staging_on_disk_failure_or_interrupt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    interrupted: bool,
) -> None:
    source = tmp_path / "source.age"
    payload = b"synthetic ciphertext fixture"
    source.write_bytes(payload)
    output = tmp_path / "parts"
    sync = archive_parts._sync_file
    cancel = False

    def fail_after_first_part(stream: BinaryIO) -> None:
        nonlocal cancel
        sync(stream)
        if not interrupted:
            raise OSError(errno.ENOSPC, "No space left on device")
        cancel = True

    monkeypatch.setattr(archive_parts, "_sync_file", fail_after_first_part)
    with pytest.raises(
        ArchiveError, match="interrupted" if interrupted else "No space left on device"
    ):
        _split(source, output, cancelled=lambda: cancel)
    assert source.read_bytes() == payload
    _assert_unpublished(output)


def test_split_never_replaces_even_a_concurrently_created_empty_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source.age"
    source.write_bytes(b"synthetic sample")
    output = tmp_path / "parts"
    rename = archive_parts._rename_new_directory
    created_inode = None

    def concurrent_create(parent: int, old: str, new: str) -> None:
        nonlocal created_inode
        os.mkdir(new, dir_fd=parent)
        created_inode = os.stat(new, dir_fd=parent).st_ino
        rename(parent, old, new)

    monkeypatch.setattr(archive_parts, "_rename_new_directory", concurrent_create)
    with pytest.raises(ArchiveError, match="already exists"):
        _split(source, output)
    assert output.stat().st_ino == created_inode
    assert not list(output.iterdir())
    assert not list(tmp_path.glob(".telega-backup-*"))
