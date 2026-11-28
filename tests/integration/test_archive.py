"""GNU TAR recovery and failure-path tests on disposable Linux filesystems."""

import errno
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

from telega_backup.archive import ArchiveError, create_tar_archive
from telega_backup.cli import main


def _run(
    *command: str | Path,
    check: bool = True,
    cwd: Path | None = None,
    input: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        check=check,
        cwd=cwd,
        input=input,
        capture_output=True,
        text=True,
        env={"LC_ALL": "C.UTF-8"},
        timeout=15,
    )


@pytest.fixture(scope="module")
def gnu_tar() -> str:
    tar = shutil.which("tar")
    assert tar is not None and "GNU tar" in _run(tar, "--version").stdout
    return tar


def _restore(tar: str, archive: Path, restored: Path) -> None:
    restored.mkdir()
    _run(
        tar,
        "--extract",
        "--file",
        archive,
        "--directory",
        restored,
        "--acls",
        "--xattrs",
        "--same-permissions",
        "--no-same-owner",
    )


def _assert_no_archive(output: Path) -> None:
    assert not os.path.lexists(output)
    assert not list(output.parent.glob(".telega-backup-*.tmp"))


def test_independent_tar_round_trip(
    synthetic_source: Path, tmp_path: Path, gnu_tar: str
) -> None:
    source = synthetic_source
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "outside-only.txt").write_bytes(b"Separate synthetic directory")
    (source / "outside-link").symlink_to(outside, target_is_directory=True)
    binary = source / "binary.bin"
    os.link(binary, source / "binary-hard-link")
    os.utime(binary, ns=(1_600_000_000_000_000_000, 1_700_000_000_123_456_789))
    original_stat = binary.stat()
    output = tmp_path / "fixture.tar"

    integrity = create_tar_archive(source, output)
    assert binary.stat() == original_stat
    assert binary.stat().st_atime_ns == original_stat.st_atime_ns
    assert binary.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert integrity.size_bytes == output.stat().st_size
    checksum = _run("/usr/bin/sha256sum", output).stdout.split()[0]
    assert integrity.sha256 == checksum

    listing = _run(
        gnu_tar, "--list", "--quoting-style=literal", "--file", output
    ).stdout
    members = listing.splitlines()
    assert all(name.startswith("./") for name in members)
    assert "./empty-directory/" in members
    assert "./résumé.txt" in members
    assert "./outside-link" in members
    assert "outside-only.txt" not in listing
    metadata = (source / "permissions.txt").stat()
    detail = _run(
        gnu_tar,
        "--list",
        "--verbose",
        "--numeric-owner",
        "--file",
        output,
        "--",
        "./permissions.txt",
    ).stdout
    assert f" {metadata.st_uid}/{metadata.st_gid} " in detail

    restored = tmp_path / "restored"
    _restore(gnu_tar, output, restored)
    assert (restored / "empty-directory").is_dir()
    for relative in (
        "nested/subdirectory/example.txt",
        "empty.txt",
        "binary.bin",
        "binary-hard-link",
        "résumé.txt",
        "permissions.txt",
    ):
        assert (restored / relative).read_bytes() == (source / relative).read_bytes()
    assert (restored / "binary.bin").stat().st_ino == (
        restored / "binary-hard-link"
    ).stat().st_ino
    assert (restored / "binary.bin").stat().st_mtime_ns == original_stat.st_mtime_ns
    assert stat.S_IMODE((restored / "permissions.txt").stat().st_mode) == 0o640
    assert os.readlink(restored / "relative-link") == "nested/subdirectory/example.txt"
    assert os.readlink(restored / "outside-link") == str(outside)
    assert not (restored / "outside-only.txt").exists()


def test_checksum_detects_modified_archive(
    synthetic_source: Path, tmp_path: Path
) -> None:
    output = tmp_path / "fixture.tar"
    integrity = create_tar_archive(synthetic_source, output)
    altered = tmp_path / "altered.tar"
    shutil.copyfile(output, altered)
    with altered.open("r+b") as stream:
        damaged = bytes([stream.read(1)[0] ^ 1])
        stream.seek(0)
        stream.write(damaged)
    result = _run(
        "/usr/bin/sha256sum",
        "--check",
        cwd=tmp_path,
        input=f"{integrity.sha256}  {altered.name}\n",
        check=False,
    )
    assert result.returncode == 1
    assert "FAILED" in result.stdout


def test_extended_attributes(
    synthetic_source: Path, tmp_path: Path, gnu_tar: str
) -> None:
    attr_name = "user.telega-test"
    attr_value = b"\x00synthetic\xff"
    try:
        os.setxattr(synthetic_source / "binary.bin", attr_name, attr_value)
    except OSError as error:
        if error.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
            pytest.skip("Test filesystem does not support user extended attributes.")
        raise
    output = tmp_path / "fixture.tar"
    create_tar_archive(synthetic_source, output)
    restored = tmp_path / "restored"
    _restore(gnu_tar, output, restored)
    assert os.getxattr(restored / "binary.bin", attr_name) == attr_value


def test_access_and_default_acls(
    synthetic_source: Path, tmp_path: Path, gnu_tar: str
) -> None:
    setfacl, getfacl = shutil.which("setfacl"), shutil.which("getfacl")
    if setfacl is None or getfacl is None:
        pytest.skip("POSIX ACL utilities are unavailable.")
    # The current UID is mapped even inside a single-user namespace.
    uid = os.getuid()
    acl_targets = (("permissions.txt", f"u:{uid}:r--"), ("nested", f"d:u:{uid}:r-x"))
    for relative, acl in acl_targets:
        result = _run(setfacl, "-m", acl, synthetic_source / relative, check=False)
        if result.returncode and "Operation not supported" in result.stderr:
            pytest.skip("Test filesystem does not support POSIX ACLs.")
        assert result.returncode == 0, result.stderr
    output = tmp_path / "fixture.tar"
    create_tar_archive(synthetic_source, output)
    restored = tmp_path / "restored"
    _restore(gnu_tar, output, restored)
    for relative, _ in acl_targets:
        expected = _run(getfacl, "-cn", synthetic_source / relative).stdout
        assert f"user:{uid}:r-" in expected
        assert _run(getfacl, "-cn", restored / relative).stdout == expected


def test_large_sparse_file(
    synthetic_source: Path, tmp_path: Path, gnu_tar: str
) -> None:
    size = 101 * 1024**3
    with (synthetic_source / "sparse.bin").open("w+b") as stream:
        stream.write(b"first")
        stream.seek(size - 4)
        stream.write(b"last")
        stream.flush()
        try:
            if os.lseek(stream.fileno(), 0, os.SEEK_HOLE) == size:
                pytest.skip("Test filesystem cannot locate sparse holes.")
        except OSError as error:
            if error.errno in (errno.EINVAL, errno.ENOTSUP):
                pytest.skip("Test filesystem does not support SEEK_HOLE.")
            raise

    output = tmp_path / "fixture.tar"
    result = _run(
        sys.executable,
        "-m",
        "telega_backup",
        "create-test-archive",
        "--source",
        synthetic_source,
        "--output",
        output,
    )
    assert json.loads(result.stdout)["size_bytes"] == output.stat().st_size < 1024**2
    restored = tmp_path / "restored"
    _restore(gnu_tar, output, restored)
    with (restored / "sparse.bin").open("rb") as stream:
        assert os.fstat(stream.fileno()).st_size == size
        assert stream.read(5) == b"first"
        stream.seek(size // 2)
        assert stream.read(5) == bytes(5)
        stream.seek(-4, os.SEEK_END)
        assert stream.read() == b"last"


def test_source_relative_exclusions(
    synthetic_source: Path,
    tmp_path: Path,
    gnu_tar: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (synthetic_source / "nested" / "drop.tmp").touch()
    (synthetic_source / "keep.tmp").touch()
    (synthetic_source / "résumé.bak").touch()
    cache = synthetic_source / "nested" / "cache"
    cache.mkdir()
    os.mkfifo(cache / "skipped-pipe")
    monkeypatch.setenv("TAR_OPTIONS", "--exclude=./binary.bin")
    output = tmp_path / "fixture.tar"
    create_tar_archive(
        synthetic_source,
        output,
        exclusions=("nested/*.tmp", "./nested/cache/", "r?sum?.bak"),
    )
    listing = _run(
        gnu_tar, "--list", "--quoting-style=literal", "--file", output
    ).stdout
    assert "./keep.tmp" in listing and "./binary.bin" in listing
    assert (
        "drop.tmp" not in listing
        and "cache/" not in listing
        and "résumé.bak" not in listing
    )


def test_missing_source(tmp_path: Path) -> None:
    output = tmp_path / "missing.tar"
    with pytest.raises(ArchiveError, match="No such file or directory"):
        create_tar_archive(tmp_path / "missing", output)
    _assert_no_archive(output)


def test_unreadable_source_file(synthetic_source: Path, tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("An unprivileged user is required to test unreadable files.")
    unreadable = synthetic_source / "unreadable.txt"
    unreadable.write_text("Synthetic unreadable content", encoding="utf-8")
    unreadable.chmod(0)
    output = tmp_path / "fixture.tar"
    with pytest.raises(ArchiveError, match="Permission denied"):
        create_tar_archive(synthetic_source, output)
    assert stat.S_IMODE(unreadable.stat().st_mode) == 0
    _assert_no_archive(output)


def test_unsupported_file_type(synthetic_source: Path, tmp_path: Path) -> None:
    os.mkfifo(synthetic_source / "unsupported-pipe")
    output = tmp_path / "fixture.tar"
    with pytest.raises(
        ArchiveError, match="Unsupported source file type .*unsupported-pipe"
    ):
        create_tar_archive(synthetic_source, output)
    _assert_no_archive(output)


def test_existing_output_and_dangling_symlink(
    synthetic_source: Path, tmp_path: Path
) -> None:
    output = tmp_path / "fixture.tar"
    original = b"Existing synthetic archive"
    output.write_bytes(original)
    with pytest.raises(ArchiveError, match="output already exists"):
        create_tar_archive(synthetic_source, output)
    assert output.read_bytes() == original

    link = tmp_path / "dangling.tar"
    missing = tmp_path / "unused.tar"
    link.symlink_to(missing)
    with pytest.raises(ArchiveError, match="output already exists"):
        create_tar_archive(synthetic_source, link)
    assert os.readlink(link) == str(missing)
    assert not missing.exists()


def test_output_cannot_be_in_source_tree(
    synthetic_source: Path, tmp_path: Path
) -> None:
    alias = tmp_path / "source-alias"
    alias.symlink_to(synthetic_source / "nested", target_is_directory=True)
    for directory in (synthetic_source, synthetic_source / "nested", alias):
        output = directory / "fixture.tar"
        with pytest.raises(ArchiveError, match="output directory must be outside"):
            create_tar_archive(synthetic_source, output)
        _assert_no_archive(output)
    with pytest.raises(ArchiveError, match="Not a directory"):
        create_tar_archive(alias, tmp_path / "fixture.tar")


def _replace_tar(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: str) -> None:
    fake = tmp_path / "tar"
    fake.write_text(f"#!{sys.executable}\nimport sys\n{code}\n", encoding="utf-8")
    fake.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))


def test_zero_exit_with_warning_cannot_publish(
    synthetic_source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _replace_tar(
        tmp_path,
        monkeypatch,
        "sys.stdout.buffer.write(b'partial fixture archive')\n"
        "sys.stderr.write('synthetic capture warning\\n')",
    )
    output = tmp_path / "fixture.tar"
    with pytest.raises(ArchiveError, match=r"status 0\).*synthetic capture warning"):
        create_tar_archive(synthetic_source, output)
    _assert_no_archive(output)


def test_truncated_tar_cannot_publish(
    synthetic_source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tarfile.TarInfo(".")
    root.type = tarfile.DIRTYPE
    _replace_tar(tmp_path, monkeypatch, f"sys.stdout.buffer.write({root.tobuf()!r})")
    output = tmp_path / "fixture.tar"
    with pytest.raises(ArchiveError, match="TAR end marker is missing"):
        create_tar_archive(synthetic_source, output)
    _assert_no_archive(output)


def test_missing_tar_members_cannot_publish(
    synthetic_source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tarfile.TarInfo(".")
    root.type = tarfile.DIRTYPE
    _replace_tar(
        tmp_path,
        monkeypatch,
        f"sys.stdout.buffer.write({root.tobuf()!r} + bytes(1024))",
    )
    output = tmp_path / "fixture.tar"
    with pytest.raises(ArchiveError, match="TAR member count 1 differs"):
        create_tar_archive(synthetic_source, output)
    _assert_no_archive(output)


def test_output_created_during_capture_is_preserved(
    synthetic_source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "fixture.tar"
    original_link = os.link

    def concurrent_publication(*args, **kwargs) -> None:
        output.write_bytes(b"Concurrent synthetic data")
        original_link(*args, **kwargs)

    monkeypatch.setattr(os, "link", concurrent_publication)
    with pytest.raises(ArchiveError, match="output already exists"):
        create_tar_archive(synthetic_source, output)
    assert output.read_bytes() == b"Concurrent synthetic data"
    assert not list(tmp_path.glob(".telega-backup-*.tmp"))


def test_failed_write_cannot_publish(
    synthetic_source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_sync(_fd: int) -> None:
        raise OSError(errno.ENOSPC, "Synthetic out-of-space condition")

    output = tmp_path / "fixture.tar"
    monkeypatch.setattr(os, "fsync", fail_sync)
    with pytest.raises(ArchiveError, match="Synthetic out-of-space condition"):
        create_tar_archive(synthetic_source, output)
    _assert_no_archive(output)


def test_output_directory_moved_into_source_cannot_publish(
    synthetic_source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output_directory = tmp_path / "output"
    output_directory.mkdir()
    moved = synthetic_source / "moved-output"
    original_fsync = os.fsync

    def move_before_publication(fd: int) -> None:
        original_fsync(fd)
        output_directory.rename(moved)

    monkeypatch.setattr(os, "fsync", move_before_publication)
    with pytest.raises(ArchiveError, match="output directory must be outside"):
        create_tar_archive(synthetic_source, output_directory / "fixture.tar")
    _assert_no_archive(moved / "fixture.tar")


@pytest.mark.parametrize(
    ("signum", "close_stdout"), [(signal.SIGINT, True), (signal.SIGTERM, False)]
)
def test_interrupted_cli_reaps_tar_and_cleans_staging(
    synthetic_source: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    signum: signal.Signals,
    close_stdout: bool,
) -> None:
    ready = tmp_path / "tar-ready"
    writing = ready.with_suffix(".writing")
    _replace_tar(
        tmp_path,
        monkeypatch,
        "import os\nimport time\nfrom pathlib import Path\n"
        "sys.stdout.buffer.write(b'synthetic partial capture')\n"
        "sys.stdout.flush()\n"
        f"if {close_stdout!r}:\n    os.close(sys.stdout.fileno())\n"
        f"Path({str(writing)!r}).write_text(str(os.getpid()))\n"
        f"Path({str(writing)!r}).rename({str(ready)!r})\n"
        "time.sleep(10)",
    )
    output = tmp_path / "fixture.tar"
    with subprocess.Popen(
        [
            sys.executable,
            "-m",
            "telega_backup",
            "create-test-archive",
            "--source",
            str(synthetic_source),
            "--output",
            str(output),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={"PATH": str(tmp_path), "LC_ALL": "C.UTF-8"},
    ) as cli:
        try:
            deadline = time.monotonic() + 5
            while (
                not ready.exists()
                and cli.poll() is None
                and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            assert ready.exists(), "Synthetic TAR process did not start."
            tar_pid = int(ready.read_text())
            cli.send_signal(signum)
            stdout, stderr = cli.communicate(timeout=5)
        finally:
            if cli.poll() is None:
                cli.kill()
    assert cli.returncode == 128 + signum
    assert not stdout and "Archive creation interrupted" in stderr
    _assert_no_archive(output)
    with pytest.raises(ProcessLookupError):
        os.kill(tar_pid, 0)
    assert (synthetic_source / "binary.bin").read_bytes() == b"\x00\xff\x10\x80"


def test_cli_reports_failure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "unused.tar"
    status = main(
        [
            "create-test-archive",
            "--source",
            str(tmp_path / "missing"),
            "--output",
            str(output),
        ]
    )
    captured = capsys.readouterr()
    assert status == 1 and not captured.out
    assert "No such file or directory" in captured.err
    _assert_no_archive(output)
