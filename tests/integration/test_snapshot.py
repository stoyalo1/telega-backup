"""Exercise the signed snapshot trust boundary with real, disposable keys."""

import errno
import hashlib
import json
import os
import re
import shutil
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import pytest

from telega_backup import archive, archive_parts
from telega_backup.archive import ArchiveError
from telega_backup.encrypted_archive import EncryptedArchive, create_encrypted_archive
from telega_backup.manifests import (
    ArchiveId,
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
from telega_backup.snapshot import publish_snapshot, reassemble_archive, verify_snapshot


def _run(*arguments: str | Path, input: bytes | None = None) -> bytes:
    return subprocess.run(
        arguments, input=input, capture_output=True, check=True, timeout=20
    ).stdout


def _signing_pair(directory: Path, name: str) -> tuple[Path, Path]:
    private = directory / f"{name}.key"
    public = directory / f"{name}.pub"
    _run("minisign", "-G", "-W", "-s", private, "-p", public)
    return private, public


@pytest.fixture(scope="module", autouse=True)
def required_tools() -> None:
    for name in ("minisign", "age", "age-keygen", "zstd", "tar", "jq"):
        if shutil.which(name) is None:
            pytest.fail(f"The signed snapshot tests require {name}.")


@dataclass(frozen=True)
class Captures:
    directory: Path
    identity: Path
    recipient: str
    signing_key: Path
    trusted_key: Path
    manifest: SnapshotManifest
    archives: dict[ArchiveId, tuple[Path, EncryptedArchive]]

    def publish(self, output: Path, part_size: int | None = 96) -> TransportIndex:
        return publish_snapshot(
            self.manifest,
            self.archives,
            output,
            recipients=(self.recipient,),
            signing_key=self.signing_key,
            signing_public_key=self.trusted_key,
            part_size=part_size,
        )


@pytest.fixture
def captures(tmp_path: Path, synthetic_source: Path) -> Iterator[Captures]:
    with TemporaryDirectory(dir=tmp_path, prefix="separate-synthetic-keys-") as folder:
        keys = Path(folder)
        identity = keys / "synthetic-recovery-identity"
        _run("age-keygen", "-o", identity)
        recipient = _run("age-keygen", "-y", identity).decode().strip()
        private, public = _signing_pair(keys, "signer")
        (synthetic_source / "allocated.bin").write_bytes(os.urandom(1500))
        second = tmp_path / "system"
        second.mkdir()
        (second / "system.bin").write_bytes(b"separate synthetic dataset")
        start = datetime.now(UTC)
        archives = {}
        components = []
        for number, source in enumerate((synthetic_source, second)):
            path = tmp_path / f"capture-{number}.tar.zst.age"
            capture = create_encrypted_archive(source, path, recipients=(recipient,))
            archives[capture.archive.archive_id] = (path, capture)
            components.append(
                ComponentManifest(
                    ComponentId(uuid4()),
                    "application",
                    SourceMetadata(str(source), "Private fixture label"),
                    (capture.archive,),
                )
            )
        manifest = SnapshotManifest(
            SnapshotIdentity(
                RepositoryId(uuid4()), ServerId(uuid4()), SnapshotId(uuid4())
            ),
            BackupState.COMPLETED,
            BackupTimestamps(start, datetime.now(UTC)),
            tuple(components),
        )
        yield Captures(
            tmp_path, identity, recipient, private, public, manifest, archives
        )


@dataclass(frozen=True)
class Published:
    directory: Path
    index: TransportIndex
    captures: Captures

    def part(self, index: int, *, archive: int = 0) -> Path:
        record = self.index.archives[archive]
        return (
            self.directory
            / str(record.component_id)
            / str(record.archive_id)
            / f"{record.parts[index].part_id}.part"
        )

    def verify(self, *trusted: Path) -> SnapshotManifest:
        return verify_snapshot(
            self.directory,
            trusted_keys=trusted or (self.captures.trusted_key,),
            identity_file=self.captures.identity,
        )

    def reassemble(self, destination: Path) -> None:
        record = self.index.archives[0]
        assert (
            reassemble_archive(
                self.directory,
                record.archive_id,
                destination,
                trusted_keys=(self.captures.trusted_key,),
            )
            == record.ciphertext
        )


@pytest.fixture
def published(captures: Captures) -> Published:
    output = captures.directory / "snapshot"
    return Published(output, captures.publish(output), captures)


@pytest.mark.parametrize("part_size", [None, 8])
def test_complete_signed_snapshot_round_trip(
    captures: Captures, part_size: int | None
) -> None:
    directory = captures.directory / "complete"
    index = captures.publish(directory, part_size)
    result = Published(directory, index, captures)
    count = len(index.archives[0].parts)
    assert count == 1 if part_size is None else count > 100
    assert result.verify() == captures.manifest
    assert index.encrypted_manifest is not None and index.signing_key_id is not None
    index_text = (directory / "transport.json").read_text()
    assert "Private fixture label" not in index_text
    assert str(captures.directory) not in index_text
    key_line = captures.signing_key.read_text().splitlines()[1]
    if key_line in index_text:
        pytest.fail("The signing key was exposed.", pytrace=False)
    if part_size is not None:
        # Reverse the filesystem insertion order. The signed order remains unchanged.
        data = [result.part(i).read_bytes() for i in range(count)]
        for i in range(count):
            result.part(i).unlink()
        for i in reversed(range(count)):
            result.part(i).write_bytes(data[i])
    recovered = captures.directory / "assembled.tar.zst.age"
    result.reassemble(recovered)
    original = captures.archives[index.archives[0].archive_id][0]
    assert recovered.read_bytes() == original.read_bytes()
    assert original.exists()


@pytest.mark.parametrize(
    "damage",
    ["missing", "extra", "size", "corrupt", "duplicate", "substitute", "symlink"],
)
def test_unusable_parts_are_rejected_without_publishing(
    published: Published, damage: str
) -> None:
    part = published.part(0)
    original = part.read_bytes()
    match damage:
        case "missing":
            part.unlink()
        case "extra":
            (part.parent / "unexpected.part").write_bytes(original)
        case "size":
            part.write_bytes(original + b"X")
        case "corrupt":
            part.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        case "duplicate":
            part.unlink()
            os.link(published.part(1), part)
        case "substitute":
            part.write_bytes(published.part(0, archive=1).read_bytes())
        case "symlink":
            separate = published.captures.directory / "separate"
            separate.write_bytes(original)
            part.unlink()
            part.symlink_to(separate)
    output = published.captures.directory / "recovered.tar.zst.age"
    with pytest.raises(ArchiveError):
        published.reassemble(output)
    assert not output.exists()
    assert not list(output.parent.glob(".telega-backup-*"))
    with pytest.raises(ArchiveError):
        published.verify()


def _write_index(published: Published, record: dict, *, resign: bool) -> None:
    message = published.directory / "transport.json"
    message.write_text(json.dumps(record))
    if resign:
        _run(
            "minisign", "-S", "-q", "-s", published.captures.signing_key, "-m", message
        )


@pytest.mark.parametrize(
    "damage", ["aggregate", "numbering", "duplicate-id", "unsafe-id"]
)
def test_signed_invalid_structure_or_digest_is_rejected(
    published: Published, damage: str
) -> None:
    wire = json.loads(published.index.to_json())
    selected = wire["archives"][0]
    match damage:
        case "aggregate":
            selected["ciphertext"]["sha256"] = "0" * 64
        case "numbering":
            selected["parts"].reverse()
        case "duplicate-id":
            selected["parts"][1]["part_id"] = selected["parts"][0]["part_id"]
        case "unsafe-id":
            selected["parts"][0]["part_id"] = "../other-part"
    _write_index(published, wire, resign=True)
    output = published.captures.directory / "recovered.tar.zst.age"
    with pytest.raises(ArchiveError):
        published.reassemble(output)
    assert not output.exists()


@pytest.mark.parametrize(
    "damage",
    ["missing-signature", "modified-signature", "modified-index", "modified-manifest"],
)
def test_integrity_of_snapshot_metadata(published: Published, damage: str) -> None:
    directory = published.directory
    match damage:
        case "missing-signature":
            (directory / "transport.json.minisig").unlink()
        case "modified-signature":
            (directory / "transport.json.minisig").write_text("damaged signature")
        case "modified-index":
            with (directory / "transport.json").open("ab") as stream:
                stream.write(b"\n")
        case "modified-manifest":
            with (directory / "snapshot.json.age").open("ab") as stream:
                stream.write(b"X")
    with pytest.raises(ArchiveError):
        published.verify()


def test_rejects_valid_age_replacement_without_trusted_signature(
    captures: Captures,
) -> None:
    directory = captures.directory / "signed"
    published = Published(directory, captures.publish(directory, None), captures)
    plaintext = b"another synthetic payload"
    compressed = _run("zstd", "-q", "-c", input=plaintext)
    ciphertext = _run(
        "age", "--encrypt", "--recipient", captures.recipient, input=compressed
    )
    published.part(0).write_bytes(ciphertext)
    wire = json.loads(published.index.to_json())
    integrity = {
        "size_bytes": len(ciphertext),
        "sha256": hashlib.sha256(ciphertext).hexdigest(),
    }
    wire["archives"][0]["ciphertext"] = integrity
    wire["archives"][0]["parts"][0].update(integrity)
    _write_index(published, wire, resign=False)
    output = captures.directory / "replacement.tar.zst.age"
    with pytest.raises(ArchiveError, match="signature did not verify"):
        published.reassemble(output)
    assert not output.exists()


def test_key_rotation_and_reject_untrusted_bundled_key(published: Published) -> None:
    other_secret, other_public = _signing_pair(
        published.captures.trusted_key.parent, "new-signer"
    )
    old_public = published.captures.trusted_key
    with pytest.raises(ArchiveError, match="signature did not verify"):
        published.verify(other_public)
    assert published.verify(other_public, old_public) == published.captures.manifest
    # A different key can sign the exact same bytes and be present in the downloaded directory.
    shutil.copyfile(other_public, published.directory / "bundled.pub")
    _run(
        "minisign",
        "-S",
        "-q",
        "-s",
        other_secret,
        "-m",
        published.directory / "transport.json",
    )
    with pytest.raises(ArchiveError, match="signature did not verify"):
        published.verify()


def test_authenticated_manifest_must_match_the_index(published: Published) -> None:
    changed = replace(
        published.captures.manifest,
        identity=replace(
            published.captures.manifest.identity,
            snapshot_id=SnapshotId(uuid4()),
        ),
    )
    encrypted = _run(
        "age", "-r", published.captures.recipient, input=changed.to_json().encode()
    )
    (published.directory / "snapshot.json.age").write_bytes(encrypted)
    wire = json.loads(published.index.to_json())
    wire["encrypted_manifest"] = {
        "size_bytes": len(encrypted),
        "sha256": hashlib.sha256(encrypted).hexdigest(),
    }
    _write_index(published, wire, resign=True)
    with pytest.raises(ArchiveError):
        published.verify()


def test_verified_identity_rejects_an_unrelated_signed_snapshot(
    published: Published,
) -> None:
    expected = replace(published.index.identity, snapshot_id=SnapshotId(uuid4()))
    output = published.captures.directory / "wrong-snapshot.age"
    with pytest.raises(ArchiveError, match="different identity"):
        reassemble_archive(
            published.directory,
            published.index.archives[0].archive_id,
            output,
            trusted_keys=(published.captures.trusted_key,),
            expected_identity=expected,
        )
    assert not output.exists()


def test_full_snapshot_requires_every_component(published: Published) -> None:
    second = published.part(0, archive=1).parent.parent
    second.rename(published.captures.directory / "not-delivered")
    with pytest.raises(ArchiveError, match="Missing entries in snapshot"):
        published.verify()
    selected = published.captures.directory / "selected.age"
    published.reassemble(selected)
    assert selected.is_file()


@pytest.mark.parametrize(
    "failure",
    ["draft", "incomplete", "missing-input", "changed-capture", "wide-key-mode"],
)
def test_incomplete_snapshot_is_not_published(captures: Captures, failure: str) -> None:
    output = captures.directory / "refused"
    snapshot = captures.manifest
    archives = captures.archives.copy()
    match failure:
        case "draft":
            snapshot = replace(
                snapshot,
                state=BackupState.DRAFT,
                timestamps=BackupTimestamps(snapshot.timestamps.created_at),
            )
        case "incomplete":
            snapshot = replace(snapshot, state=BackupState.INCOMPLETE)
        case "missing-input":
            archives.pop(next(iter(archives)))
        case "changed-capture":
            path = list(archives.values())[-1][0]
            data = path.read_bytes()
            path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        case "wide-key-mode":
            captures.signing_key.chmod(0o640)
    with pytest.raises(ArchiveError):
        publish_snapshot(
            snapshot,
            archives,
            output,
            recipients=(captures.recipient,),
            signing_key=captures.signing_key,
            signing_public_key=captures.trusted_key,
        )
    assert not output.exists()
    assert not list(output.parent.glob(".telega-backup-*"))


def test_snapshot_interruption_after_first_archive_unpublishes_the_whole_stage(
    captures: Captures,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from telega_backup import snapshot as snapshot_module

    split = snapshot_module.split_archive
    interrupted = False
    output = captures.directory / "interrupted-snapshot"

    def interrupt_after_split(*args, **kwargs):
        nonlocal interrupted
        result = split(*args, **kwargs)
        interrupted = True
        return result

    monkeypatch.setattr(snapshot_module, "split_archive", interrupt_after_split)
    with pytest.raises(ArchiveError, match="interrupted"):
        publish_snapshot(
            captures.manifest,
            captures.archives,
            output,
            recipients=(captures.recipient,),
            signing_key=captures.signing_key,
            signing_public_key=captures.trusted_key,
            cancelled=lambda: interrupted,
        )
    assert not output.exists()
    assert not list(output.parent.glob(".telega-backup-*"))


@pytest.mark.parametrize("problem", ["exists", "disk", "interrupt"])
def test_reassembly_protects_output_and_discards_staging(
    published: Published,
    monkeypatch: pytest.MonkeyPatch,
    problem: str,
) -> None:
    output = published.captures.directory / "recovered.tar.zst.age"
    cancelled = False
    if problem == "exists":
        output.write_bytes(b"previous output")
    elif problem == "disk":

        def disk_error(_fd: int) -> None:
            raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr(archive.os, "fsync", disk_error)
    else:
        copy = archive_parts._copy_exact

        def cancel_after_part(*args, **kwargs) -> None:
            nonlocal cancelled
            copy(*args, **kwargs)
            cancelled = True

        monkeypatch.setattr(archive_parts, "_copy_exact", cancel_after_part)
    with pytest.raises(
        ArchiveError,
        match={
            "exists": "already exists",
            "disk": "No space",
            "interrupt": "interrupted",
        }[problem],
    ):
        reassemble_archive(
            published.directory,
            published.index.archives[0].archive_id,
            output,
            trusted_keys=(published.captures.trusted_key,),
            cancelled=lambda: cancelled,
        )
    assert not list(output.parent.glob(".telega-backup-*"))
    if problem == "exists":
        assert output.read_bytes() == b"previous output"
    else:
        assert not output.exists()


@pytest.mark.parametrize("tampered", [False, True])
def test_independent_documented_recovery(published: Published, tampered: bool) -> None:
    documentation = (
        Path(__file__).parents[2] / "docs" / "backup-format.md"
    ).read_text()
    script = re.search(
        r"```bash\n(# Signed snapshot emergency recovery\n.*?)```", documentation, re.S
    )
    extraction = re.search(
        r"```bash\n(# Extract the inspected synthetic payload\n.*?)```",
        documentation,
        re.S,
    )
    assert script is not None and extraction is not None
    output = published.captures.directory / "manual-recovery"
    record = published.index.archives[0]
    if tampered:
        part = published.part(0)
        data = part.read_bytes()
        part.write_bytes(bytes([data[0] ^ 1]) + data[1:])
    result = subprocess.run(
        [
            "bash",
            "--noprofile",
            "--norc",
            "-s",
            "--",
            str(published.directory),
            str(published.captures.trusted_key),
            str(published.captures.identity),
            str(published.index.identity.snapshot_id),
            str(record.archive_id),
            str(output),
        ],
        input=script.group(1) + extraction.group(1),
        text=True,
        capture_output=True,
        timeout=30,
    )
    if tampered:
        assert result.returncode != 0
        assert not (output / "payload.tar").exists()
        assert not (output / "restored").exists()
        return
    assert result.returncode == 0, result.stderr
    component = published.captures.manifest.components[0]
    restored = output / "restored"
    assert (restored / "résumé.txt").read_bytes() == (
        Path(component.source.path) / "résumé.txt"
    ).read_bytes()
    assert (restored / "allocated.bin").read_bytes() == (
        Path(component.source.path) / "allocated.bin"
    ).read_bytes()
