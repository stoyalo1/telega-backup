"""Disaster recovery from a signed portable snapshot of a disposable server."""

import errno
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
from collections.abc import Iterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID, uuid4

import pytest

from telega_backup import archive_parts, portable_export
from telega_backup.archive import ArchiveError
from telega_backup.encrypted_archive import create_encrypted_archive
from telega_backup.manifests import (
    ArchiveIntegrity,
    BackupState,
    BackupTimestamps,
    ComponentDependency,
    ComponentId,
    ComponentManifest,
    ConsistencyGroup,
    ConsistencyGroupId,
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
    publish_snapshot,
    recover_test_snapshot,
    verify_snapshot,
)


@dataclass(frozen=True)
class Entry:
    mode: int
    uid: int
    gid: int
    mtime_ns: int
    data: bytes | str | None
    attributes: dict[str, bytes]


@dataclass(frozen=True)
class ServerBackup:
    directory: Path
    package: Path
    public_key: Path
    secret_key: Path
    identity_file: Path
    recipient: str
    manifest: SnapshotManifest
    index: TransportIndex
    components: dict[str, ComponentId]
    inventory: dict[ComponentId, dict[str, Entry]]

    @property
    def keys(self) -> tuple[Path, ...]:
        return (self.public_key,)


def _run(*arguments: str | Path, input: bytes | None = None) -> bytes:
    return subprocess.run(
        arguments, input=input, capture_output=True, check=True, timeout=20
    ).stdout


def _inventory(root: Path) -> dict[str, Entry]:
    result = {}
    for path in (root, *root.rglob("*")):
        details = path.lstat()
        data: bytes | str | None = None
        attributes = {}
        if path.is_symlink():
            data = os.readlink(path)
        else:
            if path.is_file():
                data = path.read_bytes()
            attributes = {
                name: os.getxattr(path, name)
                for name in os.listxattr(path)
                if name.startswith("user.") or name.startswith("system.posix_acl_")
            }
        result[path.relative_to(root).as_posix()] = Entry(
            details.st_mode,
            details.st_uid,
            details.st_gid,
            details.st_mtime_ns,
            data,
            attributes,
        )
    return result


def _synthetic_tree(host: Path) -> dict[str, Path]:
    data = {
        "gallery": {"album/preview.bin": b"\x00\xff" + bytes(range(256)) * 4},
        "notes": {"workspace/draft.md": b"Disposable application content\n"},
        "dumps": {
            "gallery.sql": b"CREATE TABLE synthetic_gallery (id INT);\nINSERT INTO synthetic_gallery VALUES (1);\n",
            "notes.sql": b"CREATE TABLE synthetic_notes (body TEXT);\n",
        },
        "config": {
            "gallery/options.toml": b"enabled = true\n",
            "notes/options.ini": b"[test]\nmode=fixture\n",
        },
        "files": {
            "résumé.txt": "Disposable Unicode fixture\n".encode(),
            "empty.txt": b"",
        },
    }
    roots = {}
    for name, files in data.items():
        root = host / name
        root.mkdir(mode=0o750)
        roots[name] = root
        for relative, contents in files.items():
            path = root / relative
            path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
            path.write_bytes(contents)
            path.chmod(0o640)
    personal = roots["files"]
    (personal / "empty-directory").mkdir(mode=0o750)
    (personal / "shortcut").symlink_to("résumé.txt")
    os.link(personal / "résumé.txt", personal / "same-document")
    preview = roots["gallery"] / "album" / "preview.bin"
    try:
        os.setxattr(preview, "user.telega-fixture", b"synthetic\x00metadata")
    except OSError as error:
        if error.errno != errno.ENOTSUP:
            raise
    acl = subprocess.run(
        ["setfacl", "-m", f"u:{os.getuid()}:r--", preview],
        capture_output=True,
        timeout=10,
    )
    if acl.returncode:
        assert b"Operation not supported" in acl.stderr, acl.stderr
    timestamp = 1_700_000_000_123_456_789
    for root in roots.values():
        for path in (root, *root.rglob("*")):
            os.utime(path, ns=(timestamp, timestamp), follow_symlinks=False)
    return roots


@pytest.fixture(scope="module")
def server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[ServerBackup]:
    for program in ("age", "age-keygen", "minisign", "zstd", "tar", "jq", "setfacl"):
        if shutil.which(program) is None:
            pytest.fail(f"Portable recovery tests require {program}.")
    root = tmp_path_factory.mktemp("portable-synthetic-server")
    with TemporaryDirectory(dir=root, prefix="synthetic-signing-and-recovery-") as keys:
        keydir = Path(keys)
        private, public, age = (
            keydir / "signing.key",
            keydir / "trusted.pub",
            keydir / "identity",
        )
        _run("minisign", "-G", "-W", "-s", private, "-p", public)
        _run("age-keygen", "-o", age)
        recipient = _run("age-keygen", "-y", age).decode().strip()
        snapshot = root / "signed"
        with TemporaryDirectory(dir=root, prefix="original-server-") as live:
            live_root = Path(live)
            sources = _synthetic_tree(live_root)
            ids = {name: ComponentId(uuid4()) for name in sources}
            inventory = {
                ids[name]: _inventory(source) for name, source in sources.items()
            }
            archives = {}
            components = []
            begin = datetime.now(UTC)
            for name, source in sources.items():
                output = live_root / f"{name}.tar.zst.age"
                capture = create_encrypted_archive(
                    source, output, recipients=(recipient,)
                )
                archives[capture.archive.archive_id] = (output, capture)
                components.append(
                    ComponentManifest(
                        ids[name],
                        "application" if name in ("gallery", "notes") else "system",
                        SourceMetadata(str(source), name),
                        (capture.archive,),
                    )
                )
            manifest = SnapshotManifest(
                SnapshotIdentity(
                    RepositoryId(uuid4()), ServerId(uuid4()), SnapshotId(uuid4())
                ),
                BackupState.COMPLETED,
                BackupTimestamps(begin, datetime.now(UTC)),
                tuple(components),
                (
                    ConsistencyGroup(
                        ConsistencyGroupId(uuid4()),
                        (ids["gallery"], ids["dumps"], ids["config"]),
                    ),
                ),
                (ComponentDependency(ids["gallery"], ids["dumps"]),),
            )
            index = publish_snapshot(
                manifest,
                archives,
                snapshot,
                recipients=(recipient,),
                signing_key=private,
                signing_public_key=public,
                part_size=128,
            )
        package = root / "portable.tar"
        assert (
            export_snapshot(
                snapshot,
                package,
                trusted_keys=(public,),
                expected_identity=manifest.identity,
            )
            == index
        )
        yield ServerBackup(
            snapshot,
            package,
            public,
            private,
            age,
            recipient,
            manifest,
            index,
            ids,
            inventory,
        )


def _files(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in root.rglob("*")
        if p.is_file()
    }


def _extract_tar(tar: Path, output: Path) -> None:
    output.mkdir(mode=0o700)
    _run(
        "tar",
        "--extract",
        "--file",
        tar,
        "--directory",
        output,
        "--no-same-owner",
        "--same-permissions",
        "--acls",
        "--xattrs",
        "--xattrs-include=user.*",
    )


def _component(tar: Path) -> ComponentId:
    return ComponentId(UUID(tar.parent.name))


def test_full_and_selective_portable_recovery(
    server: ServerBackup, tmp_path: Path
) -> None:
    assert all(
        not Path(component.source.path).exists()
        for component in server.manifest.components
    )
    imported = tmp_path / "imported"
    assert (
        import_snapshot(
            server.package,
            imported,
            trusted_keys=server.keys,
            expected_identity=server.manifest.identity,
        )
        == server.index
    )
    assert _files(imported) == _files(server.directory)
    assert (
        verify_snapshot(
            imported, trusted_keys=server.keys, identity_file=server.identity_file
        )
        == server.manifest
    )
    recovered = recover_test_snapshot(
        imported,
        tmp_path / "full",
        trusted_keys=server.keys,
        identity_file=server.identity_file,
        expected_identity=server.manifest.identity,
    )
    assert {_component(tar) for tar in recovered} == set(server.components.values())
    for tar in recovered:
        component = _component(tar)
        dest = tmp_path / f"restored-{component}"
        _extract_tar(tar, dest)
        assert _inventory(dest) == server.inventory[component]
        if component == server.components["files"]:
            assert (dest / "résumé.txt").stat().st_ino == (
                dest / "same-document"
            ).stat().st_ino

    selected = server.components["notes"]
    other = imported / str(server.components["gallery"])
    other.rename(tmp_path / "not-downloaded")
    selective = recover_test_snapshot(
        imported,
        tmp_path / "selective",
        trusted_keys=server.keys,
        identity_file=server.identity_file,
        component_ids=(selected,),
    )
    assert [_component(tar) for tar in selective] == [selected]
    assert selective[0].read_bytes() == next(
        tar.read_bytes() for tar in recovered if _component(tar) == selected
    )
    with pytest.raises(ArchiveError, match="Missing entries"):
        recover_test_snapshot(
            imported,
            tmp_path / "unpublished",
            trusted_keys=server.keys,
            identity_file=server.identity_file,
        )
    assert not (tmp_path / "unpublished").exists()


def test_independent_portable_disaster_recovery(
    server: ServerBackup, tmp_path: Path
) -> None:
    unpacked = tmp_path / "gnu-unpacked"
    unpacked.mkdir(mode=0o700)
    _run(
        "tar",
        "--extract",
        "--file",
        server.package,
        "--directory",
        unpacked,
        "--no-same-owner",
        "--no-same-permissions",
    )
    assert _files(unpacked) == _files(server.directory)
    documentation = (
        Path(__file__).parents[2] / "docs" / "backup-format.md"
    ).read_text()
    recovery = re.search(
        r"```bash\n(# Signed snapshot emergency recovery\n.*?)```", documentation, re.S
    )
    extraction = re.search(
        r"```bash\n(# Extract the inspected synthetic payload\n.*?)```",
        documentation,
        re.S,
    )
    assert recovery is not None and extraction is not None
    for archive in server.index.archives:
        target = tmp_path / str(archive.archive_id)
        completed = subprocess.run(
            [
                "bash",
                "--noprofile",
                "--norc",
                "-s",
                "--",
                str(unpacked),
                str(server.public_key),
                str(server.identity_file),
                str(server.manifest.identity.snapshot_id),
                str(archive.archive_id),
                str(target),
            ],
            input=recovery.group(1) + extraction.group(1),
            text=True,
            capture_output=True,
            timeout=30,
        )
        assert completed.returncode == 0, completed.stderr
        assert _inventory(target / "restored") == server.inventory[archive.component_id]


def _damaged_package(
    server: ServerBackup, output: Path, damage: str, sentinel: Path
) -> None:
    first = server.index.archives[0]
    prefix = f"{first.component_id}/{first.archive_id}/"
    part_name = prefix + f"{first.parts[0].part_id}.part"
    with (
        tarfile.open(server.package) as original,
        tarfile.open(output, "w", format=tarfile.USTAR_FORMAT) as changed,
    ):
        for member in original:
            if damage == "missing-component" and member.name.startswith(prefix):
                continue
            file = original.extractfile(member)
            assert file is not None
            with file:
                data = file.read()
            if member.name == "transport.json.minisig" and damage == "signature":
                data = b"invalid detached signature\n"
                member.size = len(data)
            if member.name == part_name:
                if damage == "corrupted-part":
                    data = bytes([data[0] ^ 1]) + data[1:]
                elif damage in ("absolute", "traversal"):
                    member.name = (
                        str(sentinel) if damage == "absolute" else "../sentinel"
                    )
                elif damage in ("symlink", "hardlink", "fifo"):
                    member.type = {
                        "symlink": tarfile.SYMTYPE,
                        "hardlink": tarfile.LNKTYPE,
                        "fifo": tarfile.FIFOTYPE,
                    }[damage]
                    member.linkname = str(sentinel)
                    member.size = 0
                    data = b""
                elif damage == "pax-path":
                    extension = tarfile.TarInfo("././@PaxHeader")
                    extension.type = tarfile.XHDTYPE
                    record = b"20 path=../sentinel\n"
                    extension.size = len(record)
                    changed.addfile(extension, io.BytesIO(record))
                if damage == "duplicate":
                    changed.addfile(member, io.BytesIO(data))
            changed.addfile(member, io.BytesIO(data))
        if damage == "unexpected":
            member = tarfile.TarInfo("foreign.part")
            member.size = 1
            changed.addfile(member, io.BytesIO(b"X"))


@pytest.mark.parametrize(
    "damage",
    [
        "missing-component",
        "corrupted-part",
        "signature",
        "absolute",
        "traversal",
        "symlink",
        "hardlink",
        "fifo",
        "pax-path",
        "duplicate",
        "unexpected",
    ],
)
def test_import_rejects_invalid_exports(
    server: ServerBackup, tmp_path: Path, damage: str
) -> None:
    sentinel = tmp_path / "sentinel"
    sentinel.write_bytes(b"separate synthetic sentinel")
    damaged = tmp_path / "invalid.tar"
    _damaged_package(server, damaged, damage, sentinel)
    output = tmp_path / "unpublished"
    with pytest.raises(ArchiveError):
        import_snapshot(damaged, output, trusted_keys=server.keys)
    assert not output.exists()
    assert sentinel.read_bytes() == b"separate synthetic sentinel"
    assert not list(tmp_path.glob(".telega-backup-*"))


def test_export_refuses_an_incomplete_snapshot(
    server: ServerBackup, tmp_path: Path
) -> None:
    incomplete = shutil.copytree(server.directory, tmp_path / "incomplete")
    missing = server.index.archives[-1]
    (incomplete / str(missing.component_id)).rename(tmp_path / "missing-component")
    with pytest.raises(ArchiveError, match="Missing entries"):
        export_snapshot(
            incomplete, tmp_path / "unpublished.tar", trusted_keys=server.keys
        )
    assert not (tmp_path / "unpublished.tar").exists()
    assert not list(tmp_path.glob(".telega-backup-*"))


@pytest.mark.parametrize("operation", ["export", "import"])
@pytest.mark.parametrize("failure", ["cancel", "disk"])
def test_transfer_cleans_up_after_interrupt_or_disk_failure(
    server: ServerBackup,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    failure: str,
) -> None:
    source = server.directory if operation == "export" else server.package
    transfer = export_snapshot if operation == "export" else import_snapshot
    module = archive_parts if operation == "export" else portable_export
    copy = module._copy_exact
    cancelled = False

    def fail_after_copy(*args, **kwargs) -> None:
        nonlocal cancelled
        copy(*args, **kwargs)
        if failure == "disk":
            raise OSError(errno.ENOSPC, "No space left on device")
        cancelled = True

    monkeypatch.setattr(module, "_copy_exact", fail_after_copy)
    destination = tmp_path / "not-published"
    with pytest.raises(
        ArchiveError, match="interrupted" if failure == "cancel" else "No space left"
    ):
        transfer(
            source, destination, trusted_keys=server.keys, cancelled=lambda: cancelled
        )
    assert not destination.exists()
    assert not list(tmp_path.glob(".telega-backup-*"))


def test_existing_destinations_and_unexpected_identity(
    server: ServerBackup, tmp_path: Path
) -> None:
    existing = tmp_path / "existing.tar"
    existing.write_bytes(b"keep the existing file")
    with pytest.raises(ArchiveError, match="already exists"):
        export_snapshot(server.directory, existing, trusted_keys=server.keys)
    assert existing.read_bytes() == b"keep the existing file"
    previous = tmp_path / "existing-directory"
    previous.mkdir()
    with pytest.raises(ArchiveError, match="already exists"):
        import_snapshot(server.package, previous, trusted_keys=server.keys)
    assert not list(previous.iterdir())
    mismatch = replace(server.manifest.identity, snapshot_id=SnapshotId(uuid4()))
    replayed = tmp_path / "replayed"
    with pytest.raises(ArchiveError, match="different identity"):
        import_snapshot(
            server.package,
            replayed,
            trusted_keys=server.keys,
            expected_identity=mismatch,
        )
    assert not replayed.exists()


@pytest.mark.parametrize("extra", [False, True])
def test_import_requires_an_intact_tar_ending(
    server: ServerBackup, tmp_path: Path, extra: bool
) -> None:
    damaged = tmp_path / "bad-ending.tar"
    data = server.package.read_bytes()
    damaged.write_bytes(data + b"X" if extra else data[:-512])
    output = tmp_path / "unpublished"
    with pytest.raises(ArchiveError, match="Unexpected bytes|end marker is incomplete"):
        import_snapshot(damaged, output, trusted_keys=server.keys)
    assert not output.exists()
    assert not list(tmp_path.glob(".telega-backup-*"))


def test_ciphertext_import_succeeds_but_incorrect_identity_cannot_recover(
    server: ServerBackup, tmp_path: Path
) -> None:
    imported = tmp_path / "authenticated-ciphertext"
    assert (
        import_snapshot(server.package, imported, trusted_keys=server.keys)
        == server.index
    )
    wrong = tmp_path / "synthetic-unrelated-identity"
    _run("age-keygen", "-o", wrong)
    destination = tmp_path / "unpublished"
    try:
        with pytest.raises(ArchiveError, match="age manifest decryption failed"):
            recover_test_snapshot(
                imported, destination, trusted_keys=server.keys, identity_file=wrong
            )
    finally:
        wrong.unlink()
    assert not destination.exists()


def test_recovery_requires_the_protected_payload_integrity(
    server: ServerBackup, tmp_path: Path
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "data").write_bytes(b"Only disposable data")
    raw = tmp_path / "capture.age"
    begin = datetime.now(UTC)
    captured = create_encrypted_archive(source, raw, recipients=(server.recipient,))
    wrong = replace(
        captured.archive,
        payload=ArchiveIntegrity(captured.archive.payload.size_bytes, "0" * 64),
    )
    component = ComponentManifest(
        ComponentId(uuid4()), "system", SourceMetadata("synthetic"), (wrong,)
    )
    manifest = SnapshotManifest(
        replace(server.manifest.identity, snapshot_id=SnapshotId(uuid4())),
        BackupState.COMPLETED,
        BackupTimestamps(begin, datetime.now(UTC)),
        (component,),
    )
    signed = tmp_path / "signed"
    publish_snapshot(
        manifest,
        {wrong.archive_id: (raw, replace(captured, archive=wrong))},
        signed,
        recipients=(server.recipient,),
        signing_key=server.secret_key,
        signing_public_key=server.public_key,
    )
    package = tmp_path / "portable.tar"
    export_snapshot(signed, package, trusted_keys=server.keys)
    imported = tmp_path / "imported"
    import_snapshot(package, imported, trusted_keys=server.keys)
    assert (
        verify_snapshot(
            imported, trusted_keys=server.keys, identity_file=server.identity_file
        )
        == manifest
    )
    with pytest.raises(ArchiveError, match="protected payload digest and size"):
        recover_test_snapshot(
            imported,
            tmp_path / "unpublished",
            trusted_keys=server.keys,
            identity_file=server.identity_file,
        )
    assert not (tmp_path / "unpublished").exists()
    assert not list(tmp_path.glob(".telega-backup-*"))


def test_export_preserves_the_original_signed_bytes(
    server: ServerBackup, tmp_path: Path
) -> None:
    source = shutil.copytree(server.directory, tmp_path / "edited-format")
    message = source / "transport.json"
    message.write_text(json.dumps(json.loads(message.read_text()), indent=2) + "\n")
    _run("minisign", "-S", "-q", "-s", server.secret_key, "-m", message)
    portable = tmp_path / "portable.tar"
    export_snapshot(source, portable, trusted_keys=server.keys)
    imported = tmp_path / "imported"
    import_snapshot(portable, imported, trusted_keys=server.keys)
    assert _files(imported) == _files(source)


def test_size_only_pax_header_supports_large_unsplit_parts() -> None:
    name = "/".join([str(uuid4()) for _ in range(3)]) + ".part"
    size = 101 * 1024**3
    encoded = portable_export._encode_header(name, size)
    decoded = portable_export._read_header(io.BytesIO(encoded), None)
    assert decoded is not None and (decoded.name, decoded.size) == (name, size)
    with tarfile.open(fileobj=io.BytesIO(encoded), mode="r:") as archive:
        member = archive.next()
    assert member is not None and (member.name, member.size) == (name, size)
