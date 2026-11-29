"""Synthetic version 1 filesystem metadata and failure-path tests."""

import errno
import json
import os
import stat
import struct
import subprocess
import tarfile
from io import BytesIO
from uuid import uuid4

import pytest
from test_safe_recovery import _open_store, _options, _signed_tar
from test_streaming_snapshot import capture as capture

from telega_backup import metadata_worker, recovery
from telega_backup.filesystem_metadata import (
    ACCESS_ACL,
    DEFAULT_ACL,
    FILE_CAPS,
    ArchivedMetadata,
    MetadataError,
    MetadataPolicy,
    OwnershipMode,
    plan_entry,
)
from telega_backup.metadata_worker import MetadataNode, MetadataWorker, apply_local
from telega_backup.recovery import plan_recovery, restore_snapshot
from telega_backup.storage import _directory
from telega_backup.storage_provider import IntegrityError, TransferCancelled

_OLD_UID = 23000
_OLD_GID = 23001


def _tar(*, unknown=False, foreign=True):
    archive_file = BytesIO()
    with tarfile.open(
        fileobj=archive_file, mode="w", format=tarfile.PAX_FORMAT
    ) as archive:

        def member(path, mode, kind=tarfile.REGTYPE):
            info = tarfile.TarInfo(path)
            info.type, info.mode = kind, mode
            info.uid = _OLD_UID if foreign else os.geteuid()
            info.gid = _OLD_GID if foreign else os.getegid()
            info.mtime = 1710000000
            return info

        directory = member("folder", 0o1750, tarfile.DIRTYPE)
        directory.pax_headers["SCHILY.acl.default"] = (
            f"user::rwx\nuser:{os.geteuid()}:r-x\ngroup::r-x\nmask::r-x\nother::---"
        )
        archive.addfile(directory)
        file = member("folder/app", 0o4750)
        file.pax_headers.update(
            {
                "SCHILY.acl.access": f"user::rwx\nuser:{os.geteuid()}:r-x\ngroup::r-x\nmask::r-x\nother::---",
                "SCHILY.xattr.user.fixture": "synthetic value",
            }
        )
        if unknown:
            file.pax_headers["SCHILY.xattr.trusted.unsupported"] = "synthetic"
        payload = b"verified synthetic data\x00"
        file.size = len(payload)
        archive.addfile(file, BytesIO(payload))
        alias = member("folder/alias", 0o4750, tarfile.LNKTYPE)
        alias.linkname = "folder/app"
        archive.addfile(alias)
        link = member("folder/shortcut", 0o777, tarfile.SYMTYPE)
        link.linkname = "app"
        archive.addfile(link)
    return archive_file.getvalue()


def test_current_owner_acl_xattrs_preview_and_readback(capture, tmp_path):
    snapshot = _signed_tar(tmp_path, capture, _tar(unknown=True))
    policy = MetadataPolicy(acls=True, special_bits=0o1000)
    output = tmp_path / "restored"
    with _open_store(tmp_path, snapshot, capture) as reader:
        options = _options(capture, metadata_policy=policy)
        preview = plan_recovery(reader, output, **options)
        document = json.loads(preview.to_json())["metadata"]
        assert document["ownership_mode"] == "current"
        assert document["planned"]["ownership"] == 3
        assert document["omitted_by_policy"] == {"archived_owner": 3, "setuid": 1}
        assert document["unsupported"] == {"other_xattr": 1}
        assert {
            "target_uid": os.geteuid(),
            "target_gid": os.getegid(),
            "source_uid": _OLD_UID,
            "source_gid": _OLD_GID,
        } in document["numeric_owners"]
        assert "Planned metadata — default_acl" in preview.to_text()
        assert "synthetic value" not in preview.to_json()
        assert not output.exists()
        restored = restore_snapshot(reader, output, **options)
    root = restored.paths[0] / "folder"
    target = root / "app"
    assert (
        os.stat(target).st_uid == os.geteuid()
        and os.stat(target).st_gid == os.getegid()
    )
    assert stat.S_IMODE(root.stat().st_mode) == 0o1750
    assert stat.S_IMODE(target.stat().st_mode) == 0o750
    assert os.getxattr(target, ACCESS_ACL) and os.getxattr(root, DEFAULT_ACL)
    assert os.getxattr(target, "user.fixture") == b"synthetic value"
    assert target.read_bytes() == b"verified synthetic data\x00"
    assert (root / "alias").samefile(target)
    assert (root / "shortcut").readlink().as_posix() == "app"
    assert restored.metadata.verified["access_acl"] == 1
    assert restored.metadata.verified["default_acl"] == 1
    assert restored.metadata.omitted_by_policy["setuid"] == 1
    assert restored.metadata.unsupported == {"other_xattr": 1}


def test_gnu_tar_binary_and_text_acl_representations(capture, tmp_path):
    source = capture.source
    synthetic = source / "acl-test"
    synthetic.mkdir()
    file = synthetic / "data"
    file.write_bytes(b"synthetic GNU PAX ACL round trip")
    for acl, path in (
        (f"u:{os.geteuid()}:r--", file),
        (f"d:u:{os.geteuid()}:r-x", synthetic),
    ):
        subprocess.run(
            ("setfacl", "-m", acl, path), check=True, timeout=10, capture_output=True
        )
    snapshot = tmp_path / "snapshot"
    capture.create(snapshot)
    with _open_store(tmp_path, snapshot, capture) as reader:
        result = restore_snapshot(
            reader,
            tmp_path / "out",
            **_options(capture, metadata_policy=MetadataPolicy(acls=True)),
        )
    new = result.paths[0] / "acl-test"
    for original, restored in ((file, new / "data"), (synthetic, new)):

        def get_acl(path):
            return subprocess.run(
                ("getfacl", "-cn", path), check=True, timeout=10, capture_output=True
            ).stdout

        assert get_acl(restored) == get_acl(original)
    assert result.metadata.verified["default_acl"] == 1


def test_numeric_mapping_and_acl_principal_mapping():
    text = b"user::rw-,user:operator:rw-:23000,group::r--,mask::rw-,other::---"
    source = ArchivedMetadata(
        _OLD_UID, _OLD_GID, 0o660, 0, acl_text=((ACCESS_ACL, text),)
    )
    policy = MetadataPolicy(
        OwnershipMode.REMAP, ((_OLD_UID, 32000),), ((_OLD_GID, 32001),), acls=True
    )
    target = plan_entry(source, "file", policy, (1000, 1000))
    assert (target.uid, target.gid) == (32000, 32001)
    assert struct.pack("<HHI", 2, 6, 32000) in dict(target.xattrs)[ACCESS_ACL]
    with pytest.raises(MetadataError, match="no numeric mapping"):
        plan_entry(source, "file", MetadataPolicy(OwnershipMode.REMAP), (1000, 1000))
    with pytest.raises(MetadataError, match="Linux ID"):
        ArchivedMetadata(2**32 - 1, _OLD_GID, 0o600, 0)


@pytest.mark.parametrize(
    "enabled,invalid", [(True, False), (False, False), (True, True)]
)
def test_file_capability_requires_explicit_supported_policy(enabled, invalid):
    raw = struct.pack("<5I", 0x02000001, 1 << (11 if invalid else 10), 0, 0, 0)
    source = ArchivedMetadata(_OLD_UID, _OLD_GID, 0o750, 0, ((FILE_CAPS, raw),))
    policy = MetadataPolicy(file_capabilities=(10,) if enabled else ())
    if invalid:
        with pytest.raises(MetadataError, match="unauthorized file capability"):
            plan_entry(source, "file", policy, (1000, 1000))
    else:
        target = plan_entry(source, "file", policy, (1000, 1000))
        assert (FILE_CAPS in dict(target.xattrs)) == enabled
        assert ("file_capability" in target.omitted) != enabled


@pytest.mark.parametrize(
    "problem", ["unsupported", "write", "cancelled", "destination"]
)
def test_failed_required_metadata_keeps_output_private(
    capture, tmp_path, monkeypatch, problem
):
    snapshot = _signed_tar(tmp_path, capture, _tar(foreign=False))
    output = tmp_path / "restored"
    options = _options(capture, metadata_policy=MetadataPolicy(acls=True))
    cancelled = False
    if problem == "unsupported":
        monkeypatch.setattr(
            metadata_worker,
            "filesystem_metadata_capabilities",
            lambda fd: {"posix_acls": "unsupported", "user_xattrs": "detected"},
        )
    elif problem == "write":
        original = os.setxattr

        def fail(fd, name, value):
            if name == DEFAULT_ACL:
                raise OSError(errno.ENOSPC, "synthetic disk exhaustion")
            return original(fd, name, value)

        monkeypatch.setattr(metadata_worker.os, "setxattr", fail)
    elif problem == "cancelled":
        original_apply = metadata_worker._apply

        def cancel(*args, **kwargs):
            nonlocal cancelled
            original_apply(*args, **kwargs)
            cancelled = True

        monkeypatch.setattr(metadata_worker, "_apply", cancel)
    else:
        output.write_bytes(b"preserve")
    with _open_store(tmp_path, snapshot, capture) as reader:
        with pytest.raises(
            TransferCancelled
            if problem == "cancelled"
            else IntegrityError
            if problem != "destination"
            else recovery.AlreadyExists
        ):
            restore_snapshot(reader, output, **options, cancelled=lambda: cancelled)
    if problem == "destination":
        assert output.read_bytes() == b"preserve"
    else:
        assert not output.exists()
    report = options["storage"].inspect(tmp_path, cleanup=True)
    assert report.abandoned_jobs == report.refused_jobs == 0


def test_unauthorized_and_unauthenticated_metadata_never_contact_worker(
    capture, tmp_path, monkeypatch
):
    policy = MetadataPolicy(OwnershipMode.EXACT, special_bits=0o4000)
    snapshot = _signed_tar(tmp_path, capture, _tar(), bad_tag=True)
    options = _options(capture, metadata_policy=policy)

    def forbidden(worker):
        pytest.fail("The metadata worker was contacted before authentication")

    monkeypatch.setattr(MetadataWorker, "session", forbidden)
    output = tmp_path / "out"
    with _open_store(tmp_path, snapshot, capture) as reader:
        with pytest.raises(MetadataError, match="independently authorized"):
            restore_snapshot(reader, output, **options)
        with pytest.raises(IntegrityError, match="age decryption failed"):
            restore_snapshot(
                reader,
                output,
                **options,
                metadata_worker=MetadataWorker(tmp_path / "worker.sock"),
            )
    assert not output.exists()


@pytest.mark.parametrize(
    "substitution", ["hardlink", "symlink", "directory", "file_data"]
)
def test_staging_inode_substitution_is_refused(tmp_path, substitution):
    component, archive = str(uuid4()), str(uuid4())
    directory = tmp_path / component / archive
    directory.mkdir(parents=True)
    original = directory / "file"
    original.write_bytes(b"authorized")
    external = tmp_path.parent / f"synthetic-outside-{uuid4()}"
    path = (component, archive)
    with (
        _directory(tmp_path) as root,
        _directory(tmp_path / component) as middle,
        _directory(directory) as leaf,
    ):
        state = original.stat()
        rows = (
            MetadataNode.directory((), root),
            MetadataNode.directory((component,), middle),
            MetadataNode.directory(path, leaf),
            MetadataNode(
                (*path, "file"),
                "file",
                state.st_dev,
                state.st_ino,
                ArchivedMetadata(os.geteuid(), os.getegid(), 0o640, 0),
                (state.st_size, state.st_mtime_ns, state.st_ctime_ns),
            ),
        )
        try:
            if substitution == "hardlink":
                external.hardlink_to(original)
            elif substitution == "symlink":
                external.write_bytes(b"outside")
                original.unlink()
                original.symlink_to(external)
            elif substitution == "directory":
                original.unlink()
                original.mkdir()
            else:
                original.write_bytes(b"substitute")
            with pytest.raises((MetadataError, OSError)):
                apply_local(root, rows, MetadataPolicy(), lambda: None)
            if external.exists():
                assert external.read_bytes() == (
                    b"authorized" if substitution == "hardlink" else b"outside"
                )
        finally:
            external.unlink(missing_ok=True)


def test_worker_rejects_mismatched_authorization_and_noncanonical_paths():
    policy = MetadataPolicy(OwnershipMode.EXACT)
    digest = "c" * 64
    request = {
        "version": 1,
        "job": f"job-{uuid4()}",
        "index_sha256": digest,
        "policy": policy.to_dict(),
        "nodes": [[[".."], "directory", 1, 2, None, None]],
    }
    with pytest.raises(MetadataError, match="operator authorization"):
        metadata_worker._request(request, MetadataPolicy(), digest)
    with pytest.raises(MetadataError, match="operator authorization"):
        metadata_worker._request(request, policy, "d" * 64)
    with pytest.raises(MetadataError, match="invalid staging node"):
        metadata_worker._request(request, policy, digest)
