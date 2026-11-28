"""Independent tools and failure injection for the encrypted capture pipeline."""

import errno
import hashlib
import json
import logging
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

import pytest

from telega_backup import archive
from telega_backup.archive import ArchiveError
from telega_backup.cli import main
from telega_backup.encrypted_archive import (
    create_encrypted_archive,
    decrypt_test_archive,
)
from telega_backup.logging_setup import LOGGER_NAME
from telega_backup.manifests import ComponentId, PartId


@dataclass(frozen=True)
class Identity:
    path: Path
    recipient: str


@pytest.fixture(scope="module")
def utilities() -> dict[str, str]:
    tools = {}
    for name in ("tar", "zstd", "age", "age-keygen"):
        executable = shutil.which(name)
        if executable is None:
            pytest.fail(f"The encryption tests require the {name} executable.")
        tools[name] = executable
    return tools


def _run(*arguments: str | Path, input: bytes | None = None) -> bytes:
    return subprocess.run(
        arguments, input=input, capture_output=True, check=True, timeout=15
    ).stdout


def _identity(recovery: Path, name: str, tools: dict[str, str]) -> Identity:
    path = recovery / name
    _run(tools["age-keygen"], "-o", path)
    return Identity(path, _run(tools["age-keygen"], "-y", path).decode().strip())


@pytest.fixture
def recovery(tmp_path: Path) -> Iterator[Path]:
    with tempfile.TemporaryDirectory(dir=tmp_path, prefix="recovery-") as directory:
        yield Path(directory)


@pytest.fixture
def identity(recovery: Path, utilities: dict[str, str]) -> Identity:
    return _identity(recovery, "synthetic-identity", utilities)


def _capture_args(source: Path, output: Path, key: Identity) -> list[str]:
    return [
        "create-encrypted-test-archive",
        "--source",
        str(source),
        "--output",
        str(output),
        "--recipient",
        key.recipient,
    ]


def _recovery_args(source: Path, output: Path, key_path: Path) -> list[str]:
    return [
        "verify-encrypted-test-archive",
        "--input",
        str(source),
        "--output",
        str(output),
        "--identity-file",
        str(key_path),
    ]


def _extract(tar: str, path: Path, destination: Path) -> None:
    destination.mkdir()
    _run(
        tar,
        "--extract",
        "--directory",
        destination,
        "--file",
        path,
        "--no-same-owner",
        "--same-permissions",
        "--acls",
        "--xattrs",
    )


def _assert_removed(output: Path) -> None:
    assert not os.path.lexists(output)
    assert not list(output.parent.glob(".telega-backup-*.tmp"))


def _assert_private_material_absent(identity: Identity, *records: str) -> None:
    key = identity.path.read_text().splitlines()[-1]
    if any(key in record for record in records):
        pytest.fail("A synthetic recovery identity was emitted.", pytrace=False)


def test_cli_and_independent_recovery(
    synthetic_source: Path,
    tmp_path: Path,
    identity: Identity,
    recovery: Path,
    utilities: dict[str, str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    output = tmp_path / "fixture.tar.zst.age"
    original = synthetic_source / "binary.bin"
    timestamp = 1_700_000_000_123_456_789
    os.utime(original, ns=(timestamp, timestamp))
    os.link(original, synthetic_source / "hard-link")
    outside = tmp_path / "outside"
    outside.write_text("Separate synthetic data")
    (synthetic_source / "external-link").symlink_to(outside)
    assert (
        main(
            _capture_args(synthetic_source, output, identity)
            + ["--exclude", "empty.txt"]
        )
        == 0
    )
    cli = capsys.readouterr()
    details = json.loads(cli.out)
    assert set(details) == {"archive_id", "sha256", "size_bytes"}
    raw = output.read_bytes()
    assert raw.startswith(b"age-encryption.org/v1\n")
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert details["size_bytes"] == len(raw)
    assert details["sha256"] == hashlib.sha256(raw).hexdigest()
    assert original.stat().st_atime_ns == timestamp
    _assert_private_material_absent(identity, cli.out, cli.err)

    compressed = _run(
        utilities["age"], "--decrypt", "--identity", identity.path, output
    )
    payload = _run(utilities["zstd"], "--decompress", "--stdout", input=compressed)
    recovered = recovery / "independent.tar"
    recovered.write_bytes(payload)
    verified = recovery / "verified.tar"
    assert main(_recovery_args(output, verified, identity.path)) == 0
    cli = capsys.readouterr()
    assert json.loads(cli.out)["sha256"] == hashlib.sha256(payload).hexdigest()
    _assert_private_material_absent(identity, cli.out, cli.err)
    assert verified.read_bytes() == payload
    assert stat.S_IMODE(verified.stat().st_mode) == 0o600
    listing = _run(
        utilities["tar"], "--list", "--verbose", "--numeric-owner", "--file", recovered
    )
    assert f"{original.stat().st_uid}/{original.stat().st_gid}".encode() in listing
    restored = recovery / "restored"
    _extract(utilities["tar"], verified, restored)
    assert not (restored / "empty.txt").exists()
    assert (restored / "empty-directory").is_dir()
    for relative in (
        "nested/subdirectory/example.txt",
        "résumé.txt",
        "binary.bin",
        "permissions.txt",
    ):
        assert (restored / relative).read_bytes() == (
            synthetic_source / relative
        ).read_bytes()
    assert (restored / "binary.bin").stat().st_mtime_ns == timestamp
    assert stat.S_IMODE((restored / "permissions.txt").stat().st_mode) == 0o640
    assert (restored / "hard-link").stat().st_ino == (
        restored / "binary.bin"
    ).stat().st_ino
    assert os.readlink(restored / "external-link") == str(outside)


def test_encrypted_metadata_round_trip(
    synthetic_source: Path,
    tmp_path: Path,
    identity: Identity,
    recovery: Path,
    utilities: dict[str, str],
) -> None:
    path = synthetic_source / "permissions.txt"
    try:
        os.setxattr(path, "user.telega-encrypted-test", b"synthetic\0value")
    except OSError as error:
        if error.errno == errno.ENOTSUP:
            pytest.skip("The fixture filesystem has no user extended attributes.")
        raise
    uid = os.getuid()
    _run("setfacl", "-m", f"u:{uid}:r--", path)
    acl = _run("getfacl", "-cn", path)
    output = tmp_path / "metadata.tar.zst.age"
    create_encrypted_archive(synthetic_source, output, recipients=[identity.recipient])
    tar = recovery / "metadata.tar"
    decrypt_test_archive(output, tar, identity_file=identity.path)
    restored = recovery / "metadata"
    _extract(utilities["tar"], tar, restored)
    actual = restored / path.name
    assert os.getxattr(actual, "user.telega-encrypted-test") == b"synthetic\0value"
    assert _run("getfacl", "-cn", actual) == acl


def test_multiple_recipients_and_manifest_integrity(
    synthetic_source: Path,
    tmp_path: Path,
    recovery: Path,
    identity: Identity,
    utilities: dict[str, str],
) -> None:
    other = _identity(recovery, "other-synthetic-identity", utilities)
    encrypted = tmp_path / "shared.tar.zst.age"
    result = create_encrypted_archive(
        synthetic_source,
        encrypted,
        recipients=[identity.recipient, other.recipient],
        compression_level=1,
        compression_threads=1,
    )
    for index, selected in enumerate((identity, other)):
        recovered = decrypt_test_archive(
            encrypted, recovery / f"recovered-{index}.tar", identity_file=selected.path
        )
        assert recovered == result.archive.payload
    transport = result.transport_archive(ComponentId(uuid4()), PartId(uuid4()))
    assert transport.archive_id == result.archive.archive_id
    assert transport.parts[0].integrity == result.ciphertext
    _assert_private_material_absent(
        identity, json.dumps(transport.to_dict()), json.dumps(result.archive.to_dict())
    )
    _assert_private_material_absent(
        other, json.dumps(transport.to_dict()), json.dumps(result.archive.to_dict())
    )


@pytest.mark.parametrize("problem", ["missing", "malformed", "wrong"])
def test_rejects_invalid_recovery_identities_without_logging_them(
    problem: str,
    synthetic_source: Path,
    tmp_path: Path,
    recovery: Path,
    identity: Identity,
    utilities: dict[str, str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    encrypted = tmp_path / "encrypted.tar.zst.age"
    create_encrypted_archive(
        synthetic_source, encrypted, recipients=[identity.recipient]
    )
    invalid = recovery / "different-identity"
    if problem == "malformed":
        invalid.write_text("private-synthetic-invalid-identity-line\n")
    elif problem == "wrong":
        invalid = _identity(recovery, invalid.name, utilities).path
    output = recovery / "unpublished.tar"
    assert main(_recovery_args(encrypted, output, invalid)) == 1
    cli = capsys.readouterr()
    assert not cli.out
    assert "recovery identity" in cli.err or "age decryption" in cli.err
    assert "private-synthetic-invalid-identity-line" not in cli.err
    _assert_private_material_absent(identity, cli.out, cli.err)
    _assert_removed(output)


@pytest.mark.parametrize("truncate", [False, True])
def test_rejects_damaged_ciphertext(
    truncate: bool,
    synthetic_source: Path,
    tmp_path: Path,
    identity: Identity,
    recovery: Path,
) -> None:
    (synthetic_source / "allocated.bin").write_bytes(os.urandom(192 * 1024))
    valid = tmp_path / "valid.tar.zst.age"
    create_encrypted_archive(synthetic_source, valid, recipients=[identity.recipient])
    content = valid.read_bytes()
    changed = tmp_path / "changed.tar.zst.age"
    changed.write_bytes(
        content[:-1] if truncate else content[:-1] + bytes([content[-1] ^ 1])
    )
    recovered = recovery / "not-published.tar"
    with pytest.raises(
        ArchiveError, match="(age decryption|Zstandard decompression) failed"
    ):
        decrypt_test_archive(changed, recovered, identity_file=identity.path)
    _assert_removed(recovered)


def test_successful_age_with_invalid_zstandard_is_rejected(
    tmp_path: Path,
    identity: Identity,
    recovery: Path,
    utilities: dict[str, str],
) -> None:
    encrypted = tmp_path / "invalid.tar.zst.age"
    encrypted.write_bytes(
        _run(
            utilities["age"],
            "--encrypt",
            "--recipient",
            identity.recipient,
            input=b"synthetic non-Zstandard bytes",
        )
    )
    output = recovery / "unpublished.tar"
    with pytest.raises(ArchiveError, match="Zstandard decompression failed"):
        decrypt_test_archive(encrypted, output, identity_file=identity.path)
    _assert_removed(output)


def _replace_utility(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, code: str
) -> None:
    fake = tmp_path / name
    fake.write_text(f"#!{sys.executable}\nimport sys\n{code}\n", encoding="utf-8")
    fake.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ.get("PATH", ""))


@pytest.mark.parametrize(
    ("program", "stage"), [("zstd", "Zstandard compression"), ("age", "age encryption")]
)
def test_failed_compression_or_encryption_never_publishes(
    program: str,
    stage: str,
    synthetic_source: Path,
    tmp_path: Path,
    identity: Identity,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _replace_utility(
        tmp_path,
        monkeypatch,
        program,
        "sys.stdout.buffer.write(b'partial synthetic output')\n"
        "sys.stderr.write('sensitive subprocess diagnostic')\nraise SystemExit(7)",
    )
    output = tmp_path / "incomplete.tar.zst.age"
    assert main(_capture_args(synthetic_source, output, identity)) == 1
    captured = capsys.readouterr()
    assert not captured.out and f"{stage} failed" in captured.err
    assert "sensitive subprocess diagnostic" not in captured.err
    _assert_removed(output)


def test_decrypter_failing_after_valid_output_never_publishes(
    synthetic_source: Path,
    tmp_path: Path,
    recovery: Path,
    identity: Identity,
    utilities: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    encrypted = tmp_path / "encrypted.tar.zst.age"
    create_encrypted_archive(
        synthetic_source, encrypted, recipients=[identity.recipient]
    )
    valid_compressed = _run(
        utilities["age"], "--decrypt", "--identity", identity.path, encrypted
    )
    _replace_utility(
        tmp_path,
        monkeypatch,
        "age",
        f"sys.stdout.buffer.write({valid_compressed!r})\nraise SystemExit(9)",
    )
    output = recovery / "unpublished.tar"
    with pytest.raises(ArchiveError, match="age decryption failed"):
        decrypt_test_archive(encrypted, output, identity_file=identity.path)
    _assert_removed(output)


def test_broken_compression_pipe_is_handled(
    synthetic_source: Path,
    tmp_path: Path,
    identity: Identity,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (synthetic_source / "allocated.bin").write_bytes(os.urandom(96 * 1024))
    _replace_utility(tmp_path, monkeypatch, "zstd", "raise SystemExit(0)")
    output = tmp_path / "unpublished.tar.zst.age"
    with pytest.raises(ArchiveError, match="pipe closed"):
        create_encrypted_archive(
            synthetic_source, output, recipients=[identity.recipient]
        )
    _assert_removed(output)


def test_disk_failure_and_existing_destination(
    synthetic_source: Path,
    tmp_path: Path,
    identity: Identity,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = tmp_path / "already-present.tar.zst.age"
    existing = b"previous synthetic archive"
    output.write_bytes(existing)
    with pytest.raises(ArchiveError, match="already exists"):
        create_encrypted_archive(
            synthetic_source, output, recipients=[identity.recipient]
        )
    assert output.read_bytes() == existing

    def no_space(_descriptor: int) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(archive.os, "fsync", no_space)
    new = tmp_path / "unpublished.tar.zst.age"
    with pytest.raises(ArchiveError, match="No space left on device"):
        create_encrypted_archive(synthetic_source, new, recipients=[identity.recipient])
    _assert_removed(new)


def test_only_ciphertext_is_staged(
    synthetic_source: Path,
    tmp_path: Path,
    identity: Identity,
    utilities: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destination = tmp_path / "encrypted-only"
    destination.mkdir()
    _replace_utility(
        tmp_path,
        monkeypatch,
        "age",
        "import os, stat\nfrom pathlib import Path\n"
        f"entries = list(Path({str(destination)!r}).iterdir())\n"
        "assert len(entries) == 1 and entries[0].name.startswith('.telega-backup-')\n"
        "assert stat.S_ISFIFO(os.fstat(0).st_mode)\n"
        "assert entries[0].stat().st_ino == os.fstat(1).st_ino\n"
        f"os.execv({utilities['age']!r}, [{utilities['age']!r}, *sys.argv[1:]])",
    )
    output = destination / "archive.tar.zst.age"
    create_encrypted_archive(synthetic_source, output, recipients=[identity.recipient])
    assert list(destination.iterdir()) == [output]
    assert output.read_bytes().startswith(b"age-encryption.org/v1\n")


def test_interruption_reaps_all_pipeline_children(
    synthetic_source: Path,
    tmp_path: Path,
    identity: Identity,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "tar-running"
    _replace_utility(
        tmp_path,
        monkeypatch,
        "tar",
        "from pathlib import Path\nimport time\n"
        f"Path({str(marker)!r}).touch()\n"
        "sys.stdout.buffer.write(b'synthetic partial TAR')\nsys.stdout.flush()\ntime.sleep(15)",
    )
    output = tmp_path / "interrupted.tar.zst.age"
    with subprocess.Popen(
        [
            sys.executable,
            "-m",
            "telega_backup",
            *_capture_args(synthetic_source, output, identity),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as cli:
        try:
            deadline = time.monotonic() + 6
            while (
                not marker.exists()
                and cli.poll() is None
                and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            assert marker.exists(), "Synthetic TAR stage never started."
            children = (
                Path(f"/proc/{cli.pid}/task/{cli.pid}/children").read_text().split()
            )
            assert len(children) == 3
            cli.send_signal(signal.SIGTERM)
            stdout, stderr = cli.communicate(timeout=6)
        finally:
            if cli.poll() is None:
                cli.kill()
    assert cli.returncode == 143 and not stdout and "interrupted" in stderr
    _assert_removed(output)
    for child in children:
        with pytest.raises(ProcessLookupError):
            os.kill(int(child), 0)


@pytest.mark.parametrize(("level", "threads"), [(0, 2), (20, 2), (3, 0)])
def test_rejects_out_of_range_compression_settings(
    level: int,
    threads: int,
    synthetic_source: Path,
    tmp_path: Path,
    identity: Identity,
) -> None:
    output = tmp_path / "invalid.tar.zst.age"
    with pytest.raises(ArchiveError, match="Zstandard compression"):
        create_encrypted_archive(
            synthetic_source,
            output,
            recipients=[identity.recipient],
            compression_level=level,
            compression_threads=threads,
        )
    _assert_removed(output)


def test_incomplete_tar_is_never_published(
    synthetic_source: Path,
    tmp_path: Path,
    identity: Identity,
    utilities: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = _run(
        utilities["tar"],
        "--create",
        "--format=pax",
        "--blocking-factor=1",
        "--directory",
        synthetic_source,
        "--file=-",
        ".",
    )
    _replace_utility(
        tmp_path, monkeypatch, "tar", f"sys.stdout.buffer.write({payload[:-512]!r})"
    )
    output = tmp_path / "incomplete.tar.zst.age"
    with pytest.raises(ArchiveError, match="second TAR end block"):
        create_encrypted_archive(
            synthetic_source, output, recipients=[identity.recipient]
        )
    _assert_removed(output)


def test_disk_write_limit_during_encryption(
    synthetic_source: Path,
    tmp_path: Path,
    identity: Identity,
) -> None:
    (synthetic_source / "allocated.bin").write_bytes(os.urandom(128 * 1024))
    output = tmp_path / "write-limit.tar.zst.age"
    command = "\n".join(
        (
            "import resource, sys",
            "from telega_backup.cli import main",
            "resource.setrlimit(resource.RLIMIT_FSIZE, (16384, 16384))",
            "raise SystemExit(main(sys.argv[1:]))",
        )
    )
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            command,
            *_capture_args(synthetic_source, output, identity),
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 1 and "failed" in result.stderr and not result.stdout
    _assert_removed(output)


def test_private_key_passed_as_recipient_is_rejected_without_echo(
    synthetic_source: Path,
    tmp_path: Path,
    identity: Identity,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output = tmp_path / "invalid.tar.zst.age"
    arguments = _capture_args(synthetic_source, output, identity)
    arguments[-1] = identity.path.read_text().splitlines()[-1]
    assert main(arguments) == 1
    cli = capsys.readouterr()
    assert not cli.out and "public recipients" in cli.err
    _assert_private_material_absent(identity, cli.err)
    _assert_removed(output)


def test_age_identity_is_redacted_from_logs_and_diagnostics(
    identity: Identity,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    reset_application_logging: None,
) -> None:
    logs = tmp_path / "logs"
    monkeypatch.setenv("TELEGA_BACKUP_LOG_DIR", str(logs))
    monkeypatch.setenv("TELEGA_BACKUP_CONFIG", str(identity.path))
    monkeypatch.setenv("TELEGA_BACKUP_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("TELEGA_BACKUP_TEMP_DIR", str(tmp_path))
    monkeypatch.setenv("TELEGA_BACKUP_LOG_LEVEL", "DEBUG")
    assert main(["diagnostics", "--json"]) == 0
    logging.getLogger(LOGGER_NAME).warning(
        "Synthetic identity redaction %s", identity.path.read_text().splitlines()[-1]
    )
    assert main(["diagnostics", "--json"]) == 0
    observed = capsys.readouterr()
    file_message = (logs / "telega-backup.log").read_text()
    assert "[REDACTED]" in file_message
    _assert_private_material_absent(identity, observed.out, observed.err, file_message)
