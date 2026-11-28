"""Exercise rolling capture, durable transfer and recovery from provider bytes."""

import errno
import json
import os
import random
import selectors
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from pathlib import Path
from threading import Event, Lock
from uuid import uuid4

import pytest
from test_streaming_snapshot import Capture, _manager, _run
from test_streaming_snapshot import capture as capture
from test_telegram_storage import (
    BOT_ID,
    CHAT_ID,
    Connection,
    Reply,
    Server,
    Trial,
    _storage,
)
from test_telegram_storage import trial as trial

from telega_backup import snapshot, telegram_api
from telega_backup.catalog import (
    CatalogObject,
    CatalogScope,
    CatalogVerification,
    TelegramLocation,
)
from telega_backup.catalog_journal import CatalogPublicationUncertain
from telega_backup.catalog_recovery import RecoveryConfiguration
from telega_backup.errors import ArchiveError
from telega_backup.local_storage import LocalStorageProvider
from telega_backup.manifests import SnapshotId
from telega_backup.rolling import (
    RollingPolicy,
    capture_rolling_snapshot,
    finish_rolling_snapshot,
    inspect_rolling_transfer,
    reconcile_rolling_object,
    submit_rolling_metadata,
)
from telega_backup.rolling_journal import (
    RollingObjectState,
    RollingPhase,
    _TransferJournal,
)
from telega_backup.rolling_local import local_rolling_target
from telega_backup.rolling_telegram import (
    publish_rolling_telegram_catalog,
    reconcile_rolling_telegram_catalog,
    telegram_rolling_readback,
    telegram_rolling_upload,
)
from telega_backup.snapshot import verify_snapshot
from telega_backup.storage import StorageJob
from telega_backup.storage_provider import (
    AlreadyExists,
    IntegrityError,
    MetadataObject,
    ObjectNotFound,
    ResourceLimitExceeded,
    TransferUncertain,
    metadata_object_id,
)
from telega_backup.telegram_api import TelegramRejected, TelegramUploadUncertain
from telega_backup.telegram_catalog import TelegramCatalog, TelegramCatalogWriter


def _private(path: Path) -> Path:
    path.mkdir(mode=0o700)
    return path


def _capture(capture: Capture, workspace: Path, target, **options):
    return capture_rolling_snapshot(
        capture.draft,
        workspace,
        target,
        recipients=(capture.recipient,),
        signing_key=capture.signing,
        signing_public_key=capture.public,
        **options,
    )


def test_local_rolling_preserves_version_one_and_recovery(
    capture: Capture, tmp_path: Path
) -> None:
    workspace = _private(tmp_path / "workspace")
    remote = _private(tmp_path / "remote")
    manager = _manager(buffer_size=4096)
    provider = LocalStorageProvider(remote, storage=manager)
    identity = capture.draft.identity
    with local_rolling_target(provider, identity) as target:
        result = _capture(
            capture,
            workspace,
            target,
            policy=RollingPolicy(part_size=8192),
            storage=manager,
        )
    assert result.transfer.phase is RollingPhase.PUBLISHED
    head, records = inspect_rolling_transfer(workspace, identity)
    assert head == result.transfer
    assert all(record.state is RollingObjectState.VERIFIED for record in records)
    parts = [record for record in records if record.item.metadata is None]
    assert len(parts) > 10
    assert all(record.released for record in parts)
    assert not list(workspace.rglob("*.part"))

    published = remote.joinpath(*(str(value) for value in identity.to_dict().values()))
    manifest = verify_snapshot(
        published,
        trusted_keys=(capture.public,),
        identity_file=capture.identity,
        expected_identity=identity,
    )
    assert manifest.identity == identity
    original = (capture.source / "stream.bin").read_bytes()
    shutil.rmtree(capture.source)
    (restored,) = provider.recover_snapshot(
        identity,
        tmp_path / "recovery",
        trusted_keys=(capture.public,),
        identity_file=capture.identity,
        storage=manager,
    )
    assert _run("tar", "-xOf", restored, "./stream.bin") == original


def _telegram_draft(trial: Trial, synthetic_source: Path):
    original = trial.index.archives[0]
    from datetime import UTC, datetime

    from telega_backup.manifests import (
        BackupState,
        BackupTimestamps,
        ComponentManifest,
        SnapshotManifest,
        SourceMetadata,
    )

    return SnapshotManifest(
        trial.identity,
        BackupState.DRAFT,
        BackupTimestamps(datetime.now(UTC)),
        (
            ComponentManifest(
                original.component_id,
                "application",
                SourceMetadata(str(synthetic_source)),
                (),
            ),
        ),
    )


@pytest.mark.parametrize("catalog_outcome", ["acknowledged", "rejected", "lost_reply"])
def test_telegram_rolling_requires_cold_retrieval_then_publishes_catalog(
    trial: Trial,
    synthetic_source: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    catalog_outcome: str,
) -> None:
    workspace = _private(tmp_path / "workspace")
    draft = _telegram_draft(trial, synthetic_source)
    recipient = _run("age-keygen", "-y", trial.recovery).decode().strip()
    upload = trial.provider()
    with telegram_rolling_upload(upload, draft.identity) as target:
        pending = capture_rolling_snapshot(
            draft,
            workspace,
            target,
            recipients=(recipient,),
            signing_key=trial.signing,
            signing_public_key=trial.public,
            policy=RollingPolicy(part_size=16384),
            storage=_storage(),
        )
        with pytest.raises(IntegrityError, match="independent"):
            finish_rolling_snapshot(
                workspace,
                draft.identity,
                target,
                trusted_keys=(trial.public,),
                storage=_storage(),
            )
    assert pending.transfer.phase is RollingPhase.SEALED
    _, receipts = inspect_rolling_transfer(workspace, draft.identity)
    assert all(
        item.state is RollingObjectState.ACKNOWLEDGED and not item.released
        for item in receipts
    )
    assert list(workspace.rglob("*.part"))
    assert not trial.server.requested_files
    with pytest.raises(IntegrityError, match="distinct"):
        with telegram_rolling_readback(
            upload, workspace, draft.identity, fresh_server_confirmed=True
        ):
            pytest.fail("Uploader cache was treated as independent.")

    cold = Server(tmp_path / "verification-cache", trial.server.remote)
    monkeypatch.setattr(
        telegram_api, "HTTPConnection", lambda *_args, **_kw: Connection(cold)
    )
    verify = trial.provider(alternate=cold)
    scope = CatalogScope(draft.identity.repository_id, draft.identity.server_id)
    config = RecoveryConfiguration.from_public_keys(
        scope,
        catalog_public_keys=(trial.public,),
        snapshot_public_keys=(trial.public,),
    )
    writer = TelegramCatalogWriter(
        TelegramCatalog(verify, config),
        _private(tmp_path / "catalog-journal"),
        storage=_storage(),
    )
    with telegram_rolling_readback(
        verify, workspace, draft.identity, fresh_server_confirmed=True
    ) as target:
        result = finish_rolling_snapshot(
            workspace,
            draft.identity,
            target,
            trusted_keys=(trial.public,),
            storage=_storage(),
        )
        assert result.transfer.phase is RollingPhase.PUBLISHED
        assert not list(workspace.rglob("*.part"))

        def publish():
            return publish_rolling_telegram_catalog(
                workspace,
                target,
                writer,
                signing_key=trial.signing,
                public_key=trial.public,
                initialize=True,
                storage=_storage(),
            )

        if catalog_outcome == "rejected":
            cold.inject["sendDocument"].append(
                Reply(403, {"ok": False, "error_code": 403})
            )
            with pytest.raises(TelegramRejected):
                publish()
            assert (
                inspect_rolling_transfer(workspace, draft.identity)[0].phase
                is RollingPhase.PUBLISHED
            )
            assert not any(
                doc.name.endswith(".catalog") for doc in cold.remote.values()
            )
        if catalog_outcome == "lost_reply":
            cold.after_upload = lambda _doc: TimeoutError(
                "Synthetic catalogue acknowledgement loss."
            )
            with pytest.raises(CatalogPublicationUncertain):
                publish()
            sends = cold.calls["sendDocument"]
            with pytest.raises(TransferUncertain):
                publish()
            assert cold.calls["sendDocument"] == sends
            assert (
                inspect_rolling_transfer(workspace, draft.identity)[0].phase
                is RollingPhase.CATALOG_PENDING
            )
            cold.pinned = list(cold.remote.values())[-1]
            reference = reconcile_rolling_telegram_catalog(
                workspace, draft.identity, writer, storage=_storage()
            )
            checkpoint = writer._catalog.discover_reference(reference).signed.checkpoint
            assert cold.calls["sendDocument"] == sends
        else:
            published = publish()
            reference, checkpoint = published.reference, published.checkpoint
    assert list(cold.remote.values())[-1].name.endswith(".catalog")
    assert len(cold.requested_files) >= len(receipts)
    head, records = inspect_rolling_transfer(workspace, draft.identity)
    assert head.phase is RollingPhase.COMPLETE and head.catalog == reference
    assert all(record.verification_origin == target.origin for record in records)

    recovery = TelegramCatalog(
        trial.provider(alternate=cold), replace(config, checkpoint=checkpoint)
    )
    selected = recovery.discover_reference(reference)
    assert (
        selected.signed.catalog.snapshots[0].verification
        is CatalogVerification.INDEPENDENT
    )
    (restored,) = recovery.recover_snapshot(
        draft.identity,
        tmp_path / "telegram-recovery",
        identity_file=trial.recovery,
        source=reference,
        storage=_storage(),
    ).paths
    assert _run("tar", "-xOf", restored, "./object.bin") == random.Random(
        415
    ).randbytes(30 * 1024)


class _BlockedTarget:
    def __init__(self, inner, active: int, *, interrupted: bool = False) -> None:
        self._inner = inner
        self.reached = Event()
        self.release = Event()
        self._lock = Lock()
        self._expected = active
        self.active = 0
        self.maximum_active = 0
        self.interrupted = interrupted

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def put(self, item, chunks, cancelled):
        receipt = self._inner.put(item, chunks, cancelled)
        if item.metadata is None:
            with self._lock:
                self.active += 1
                self.maximum_active = max(self.maximum_active, self.active)
                if self.active >= self._expected:
                    self.reached.set()
            try:
                assert self.release.wait(8), (
                    "Fixture did not release the blocked upload."
                )
                if self.interrupted:
                    raise TransferUncertain(
                        "Synthetic connection lost after writing the object."
                    )
            finally:
                with self._lock:
                    self.active -= 1
        return receipt


def _wait_for_parts(workspace: Path, expected: int) -> list[Path]:
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        files = list(workspace.rglob("*.part"))
        if len(files) == expected and all(path.stat().st_size > 0 for path in files):
            return files
        time.sleep(0.01)
    pytest.fail("The capture did not fill the expected part window.")


@pytest.mark.parametrize(
    "workers, slots, byte_slots, interrupted",
    [(1, 3, 3, False), (2, 4, 2, False), (1, 3, 3, True)],
)
def test_blocked_upload_enforces_backpressure_and_limits(
    capture: Capture,
    tmp_path: Path,
    workers: int,
    slots: int,
    byte_slots: int,
    interrupted: bool,
) -> None:
    workspace = _private(tmp_path / "workspace")
    provider = LocalStorageProvider(_private(tmp_path / "stored"), storage=_manager())
    identity = capture.draft.identity
    part_size = 8192
    policy = RollingPolicy(
        part_size=part_size,
        maximum_parts=slots,
        maximum_buffer_bytes=byte_slots * part_size,
        concurrent_uploads=workers,
    )
    with (
        local_rolling_target(provider, identity) as target,
        ThreadPoolExecutor(1) as thread,
    ):
        blocked = _BlockedTarget(target, workers, interrupted=interrupted)
        future = thread.submit(
            _capture, capture, workspace, blocked, policy=policy, storage=_manager()
        )
        try:
            assert blocked.reached.wait(6)
            files = _wait_for_parts(workspace, byte_slots)
            time.sleep(0.04)
            assert set(workspace.rglob("*.part")) == set(files)
            assert sum(path.stat().st_size for path in files) == byte_slots * part_size
            assert blocked.maximum_active == workers
            assert not future.done()
            with pytest.raises(TransferUncertain, match="lock"):
                inspect_rolling_transfer(workspace, identity)
        finally:
            blocked.release.set()
        if interrupted:
            with pytest.raises(TransferUncertain):
                future.result(timeout=10)
        else:
            assert future.result(timeout=10).transfer.phase is RollingPhase.PUBLISHED
    head, records = inspect_rolling_transfer(workspace, identity)
    if interrupted:
        assert head.phase is RollingPhase.ABANDONED
        assert any(item.state is RollingObjectState.UNCERTAIN for item in records)
        assert len(list(workspace.rglob("*.part"))) == byte_slots
        assert not tuple(
            provider.discover_snapshots(
                identity.repository_id,
                identity.server_id,
                trusted_keys=(capture.public,),
            )
        )
    else:
        assert all(item.released for item in records if item.item.metadata is None)
        assert not list(workspace.rglob("*.part"))


def test_upload_rate_limit_applies_across_workers(
    capture: Capture, tmp_path: Path
) -> None:
    workspace = _private(tmp_path / "workspace")
    provider = LocalStorageProvider(_private(tmp_path / "stored"), storage=_manager())
    byte_rate = 512 * 1024
    start = time.monotonic()
    with local_rolling_target(provider, capture.draft.identity) as target:
        result = _capture(
            capture,
            workspace,
            target,
            policy=RollingPolicy(
                part_size=8192, concurrent_uploads=2, bytes_per_second=byte_rate
            ),
            storage=_manager(buffer_size=4096),
        )
    size = sum(archive.ciphertext.size_bytes for archive in result.index.archives)
    assert time.monotonic() - start >= size / byte_rate


@pytest.mark.parametrize("failure", ["corruption", "missing", "receipt_sync"])
def test_failed_independent_verification_protects_the_part(
    capture: Capture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    workspace = _private(tmp_path / "workspace")
    provider = LocalStorageProvider(_private(tmp_path / "stored"), storage=_manager())
    identity = capture.draft.identity
    with local_rolling_target(provider, identity) as target:
        original = target.read

        @contextmanager
        def faulty(item, receipt, origin, cancelled):
            if failure == "missing":
                raise ObjectNotFound("Synthetic missing destination object.")
            with original(item, receipt, origin, cancelled) as chunks:
                first = next(chunks)
                yield iter((bytes((first[0] ^ 1,)) + first[1:], *chunks))

        if failure == "receipt_sync":
            set_part = _TransferJournal.set_part

            def fail_to_sync(journal, record):
                if record.state is RollingObjectState.VERIFIED:
                    raise OSError(
                        errno.EIO, "Synthetic journal synchronization failure."
                    )
                set_part(journal, record)

            monkeypatch.setattr(_TransferJournal, "set_part", fail_to_sync)
        else:
            monkeypatch.setattr(target, "read", faulty)
        expected = {
            "corruption": IntegrityError,
            "missing": ObjectNotFound,
            "receipt_sync": ArchiveError,
        }[failure]
        with pytest.raises(expected):
            _capture(
                capture,
                workspace,
                target,
                policy=RollingPolicy(part_size=8192),
                storage=_manager(),
            )

    head, records = inspect_rolling_transfer(workspace, identity)
    assert head.phase is RollingPhase.ABANDONED
    assert records and all(not record.released for record in records)
    for record in records:
        assert tuple(workspace.rglob(record.item.path[-1]))
    job = workspace / str(identity.snapshot_id)
    report = _manager().inspect(job, cleanup=True)
    assert report.abandoned_jobs == report.refused_jobs == 1
    assert report.removed_jobs == 0


def test_staging_disk_exhaustion_keeps_unverified_bytes(
    capture: Capture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = _private(tmp_path / "workspace")
    remote = _private(tmp_path / "stored")
    provider = LocalStorageProvider(remote, storage=_manager())
    write = StorageJob.write

    def disk_full(job, stream, data):
        write(job, stream, data[: min(1024, len(data))])
        raise OSError(errno.ENOSPC, "Synthetic staging out of blocks.")

    monkeypatch.setattr(StorageJob, "write", disk_full)
    with local_rolling_target(provider, capture.draft.identity) as target:
        with pytest.raises(ArchiveError, match="out of blocks"):
            _capture(
                capture,
                workspace,
                target,
                policy=RollingPolicy(part_size=8192),
                storage=_manager(),
            )
    (retained,) = workspace.rglob("*.part")
    assert 0 < retained.stat().st_size <= 1024
    assert not list(remote.rglob("*.part"))
    head, records = inspect_rolling_transfer(workspace, capture.draft.identity)
    assert head.phase is RollingPhase.ABANDONED and not records


def test_signature_failure_cannot_publish_or_replace_completed_snapshot(
    capture: Capture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = _private(tmp_path / "workspace")
    remote = _private(tmp_path / "stored")
    provider = LocalStorageProvider(remote, storage=_manager())
    original = capture.draft.identity
    with local_rolling_target(provider, original) as target:
        _capture(
            capture,
            workspace,
            target,
            policy=RollingPolicy(part_size=32768),
            storage=_manager(),
        )
    with pytest.raises(AlreadyExists):
        with local_rolling_target(provider, original):
            pytest.fail("A completed snapshot could be replaced.")
    replacement = replace(original, snapshot_id=SnapshotId(uuid4()))
    updated = replace(capture, draft=replace(capture.draft, identity=replacement))

    def fail_signing(*_args):
        raise ArchiveError("Synthetic signing failure.")

    monkeypatch.setattr(snapshot, "_sign_index", fail_signing)
    with local_rolling_target(provider, replacement) as target:
        with pytest.raises(ArchiveError, match="signing failure"):
            _capture(
                updated,
                workspace,
                target,
                policy=RollingPolicy(part_size=32768),
                storage=_manager(),
            )
    head, records = inspect_rolling_transfer(workspace, replacement)
    assert head.phase is RollingPhase.ABANDONED and records
    assert all(record.item.metadata is None for record in records)
    assert tuple(
        provider.discover_snapshots(
            original.repository_id, original.server_id, trusted_keys=(capture.public,)
        )
    ) == (original,)
    with local_rolling_target(provider, replacement, create=False) as target:
        with pytest.raises(ObjectNotFound, match="no sealed"):
            finish_rolling_snapshot(
                workspace,
                replacement,
                target,
                trusted_keys=(capture.public,),
                storage=_manager(),
            )


@pytest.mark.parametrize("ambiguous", [False, True])
def test_telegram_stops_before_overrunning_retained_staging(
    trial: Trial,
    synthetic_source: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ambiguous: bool,
) -> None:
    workspace = _private(tmp_path / "workspace")
    draft = _telegram_draft(trial, synthetic_source)
    recipient = _run("age-keygen", "-y", trial.recovery).decode().strip()
    if ambiguous:
        trial.server.after_upload = lambda _doc: TimeoutError(
            "Synthetic lost document response."
        )
    with telegram_rolling_upload(trial.provider(), draft.identity) as target:
        with pytest.raises(
            TelegramUploadUncertain if ambiguous else ResourceLimitExceeded
        ):
            capture_rolling_snapshot(
                draft,
                workspace,
                target,
                recipients=(recipient,),
                signing_key=trial.signing,
                signing_public_key=trial.public,
                policy=RollingPolicy(part_size=8192, maximum_parts=2),
                storage=_storage(),
            )
    head, records = inspect_rolling_transfer(workspace, draft.identity)
    assert head.phase is RollingPhase.ABANDONED and records
    assert all(
        record.item.metadata is None and not record.released for record in records
    )
    assert not trial.server.requested_files
    assert len(list(workspace.rglob("*.part"))) <= 2
    if not ambiguous:
        assert len(records) == 2 and all(
            record.state is RollingObjectState.ACKNOWLEDGED for record in records
        )
        return
    (record,) = records
    assert record.state is RollingObjectState.UNCERTAIN
    (document,) = trial.server.remote.values()
    candidate = CatalogObject(
        record.item.spec,
        TelegramLocation(
            CHAT_ID,
            document.number,
            BOT_ID,
            document.fields["file_id"],
            document.fields["file_unique_id"],
        ),
    )
    cold = Server(tmp_path / "fresh", trial.server.remote)
    monkeypatch.setattr(
        telegram_api, "HTTPConnection", lambda *_args, **_kw: Connection(cold)
    )
    with telegram_rolling_readback(
        trial.provider(alternate=cold),
        workspace,
        draft.identity,
        fresh_server_confirmed=True,
    ) as target:
        recovered = reconcile_rolling_object(
            workspace, draft.identity, target, candidate, storage=_storage()
        )
        assert recovered.state is RollingObjectState.VERIFIED and recovered.released
        with pytest.raises(ObjectNotFound, match="no sealed"):
            finish_rolling_snapshot(
                workspace,
                draft.identity,
                target,
                trusted_keys=(trial.public,),
                storage=_storage(),
            )
    assert cold.calls["sendDocument"] == 0


@pytest.mark.parametrize("corrupt", [False, True])
def test_two_bot_rolling_shares_neither_cache_nor_verification_origin(
    trial: Trial, synthetic_source: Path, tmp_path: Path, corrupt: bool
) -> None:
    workspace = _private(tmp_path / "two-bot")
    draft = _telegram_draft(trial, synthetic_source)
    recipient = _run("age-keygen", "-y", trial.recovery).decode().strip()
    provider = trial.provider()
    origin = uuid4()
    cleaned = []

    class Verifier:
        bot_id = BOT_ID + 1
        chat_id = CHAT_ID
        protected_directories = ()

        @property
        def origin(self):
            return origin

        @contextmanager
        def read(self, spec, location, cancelled):
            assert location.bot_id == BOT_ID
            stored = trial.server.remote[location.file_id]
            assert stored.number == location.message_id
            payload = b"x" * len(stored.content) if corrupt else stored.content
            yield iter((payload,))

        def release_verified(self, spec, cancelled):
            (path,) = workspace.glob(f"*/objects/{spec.object_id}.json")
            durable = json.loads(path.read_text())
            assert durable["state"] == RollingObjectState.VERIFIED.value
            assert durable["verification_origin"] == str(origin)
            cleaned.append(spec.object_id)

    with telegram_rolling_upload(
        provider, draft.identity, verifier=Verifier()
    ) as target:
        expectation = (
            pytest.raises(IntegrityError, match="SHA-256") if corrupt else nullcontext()
        )
        with expectation:
            capture_rolling_snapshot(
                draft,
                workspace,
                target,
                recipients=(recipient,),
                signing_key=trial.signing,
                signing_public_key=trial.public,
                policy=RollingPolicy(part_size=8192, maximum_parts=3),
                storage=_storage(),
            )
    head, records = inspect_rolling_transfer(workspace, draft.identity)
    assert head.upload_origin != origin
    assert not trial.server.requested_files
    if corrupt:
        assert head.phase is RollingPhase.ABANDONED
        assert not cleaned
        assert all(not item.released for item in records)
        assert list(workspace.rglob("*.part"))
    else:
        assert head.phase is RollingPhase.PUBLISHED
        assert sum(item.item.metadata is None for item in records) > 3
        assert all(item.verification_origin == origin for item in records)
        assert set(cleaned) == {item.item.spec.object_id for item in records}
        assert not list(workspace.rglob("*.part"))


_PAUSE_AFTER_STORE = """
import sys
import time
from pathlib import Path
from telega_backup.local_storage import LocalStorageProvider
from telega_backup.manifests import SnapshotManifest
from telega_backup.rolling import RollingPolicy, capture_rolling_snapshot
from telega_backup.rolling_local import local_rolling_target
from telega_backup.storage import StorageManager, StoragePolicy

source, workspace, remote, recipient, signing, public = sys.argv[1:]
draft = SnapshotManifest.from_json(Path(source).read_text())
storage = StorageManager(StoragePolicy(minimum_free_bytes=0))
with local_rolling_target(LocalStorageProvider(Path(remote), storage=storage), draft.identity) as target:
    put = target.put
    def wait_after_store(item, chunks, cancelled):
        put(item, chunks, cancelled)
        print("stored", flush=True)
        time.sleep(30)

    target.put = wait_after_store
    capture_rolling_snapshot(
        draft, Path(workspace), target, recipients=(recipient,), signing_key=Path(signing),
        signing_public_key=Path(public), policy=RollingPolicy(part_size=8192), storage=storage,
    )
"""


def test_sigkill_preserves_attempt_and_reconciliation_never_resends(
    capture: Capture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = _private(tmp_path / "workspace")
    remote = _private(tmp_path / "remote")
    draft = tmp_path / "draft.json"
    draft.write_text(capture.draft.to_json())
    with subprocess.Popen(
        (
            sys.executable,
            "-c",
            _PAUSE_AFTER_STORE,
            draft,
            workspace,
            remote,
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
                assert readable.select(timeout=10), (
                    "The capture did not reach a durable upload."
                )
            assert child.stdout.readline() == b"stored\n"
        finally:
            if child.poll() is None:
                child.kill()
            assert child.wait(timeout=10) == -9
    identity = capture.draft.identity
    head, records = inspect_rolling_transfer(workspace, identity)
    assert head.phase is RollingPhase.CAPTURING
    (record,) = records
    assert record.state is RollingObjectState.ATTEMPTING and record.receipt is None
    assert list(workspace.rglob(record.item.path[-1]))
    manager = _manager()
    provider = LocalStorageProvider(remote, storage=manager)

    def no_repeat(*_args):
        pytest.fail("Reconciliation attempted to resend the stored object.")

    with local_rolling_target(provider, identity, create=False) as reopened:
        monkeypatch.setattr(reopened, "put", no_repeat)
        recovered = reconcile_rolling_object(
            workspace,
            identity,
            reopened,
            reopened.reference(record.item),
            storage=manager,
        )
        assert recovered.released and recovered.attempt == record.attempt
        with pytest.raises(ObjectNotFound, match="no sealed"):
            finish_rolling_snapshot(
                workspace,
                identity,
                reopened,
                trusted_keys=(capture.public,),
                storage=manager,
            )
    assert not list(workspace.rglob(record.item.path[-1]))
    assert list(remote.rglob(record.item.path[-1]))
    assert (
        inspect_rolling_transfer(workspace, identity)[0].phase is RollingPhase.ABANDONED
    )


def test_sealed_metadata_resume_sends_only_objects_without_an_attempt(
    trial: Trial,
    synthetic_source: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _private(tmp_path / "workspace")
    draft = _telegram_draft(trial, synthetic_source)
    identity = draft.identity
    manifest = metadata_object_id(identity, MetadataObject.MANIFEST)
    recipient = _run("age-keygen", "-y", trial.recovery).decode().strip()
    source = trial.server
    upload = trial.provider()

    def receive(document):
        if document.name == f"{manifest}.bin":
            return TimeoutError("Synthetic manifest acknowledgement loss.")
        return Reply(
            200,
            {
                "ok": True,
                "result": {
                    "message_id": document.number,
                    "chat": source.chat,
                    "document": document.fields,
                },
            },
        )

    source.after_upload = receive
    with telegram_rolling_upload(upload, identity) as target:
        with pytest.raises(TelegramUploadUncertain):
            capture_rolling_snapshot(
                draft,
                workspace,
                target,
                recipients=(recipient,),
                signing_key=trial.signing,
                signing_public_key=trial.public,
                policy=RollingPolicy(part_size=16384),
                storage=_storage(),
            )
        sends = source.calls["sendDocument"]
        with pytest.raises(TransferUncertain, match="prior envelope upload"):
            submit_rolling_metadata(
                workspace,
                identity,
                target,
                trusted_keys=(trial.public,),
                storage=_storage(),
            )
        assert source.calls["sendDocument"] == sends

    head, records = inspect_rolling_transfer(workspace, identity)
    assert head.phase is RollingPhase.SEALED
    (in_doubt,) = (record for record in records if record.item.metadata is not None)
    assert (
        in_doubt.state is RollingObjectState.UNCERTAIN
        and in_doubt.item.spec.object_id == manifest
    )
    document = next(
        doc for doc in source.remote.values() if doc.name == f"{manifest}.bin"
    )
    candidate = CatalogObject(
        in_doubt.item.spec,
        TelegramLocation(
            CHAT_ID,
            document.number,
            BOT_ID,
            document.fields["file_id"],
            document.fields["file_unique_id"],
        ),
    )
    cold = Server(tmp_path / "metadata-readback", source.remote)
    monkeypatch.setattr(
        telegram_api, "HTTPConnection", lambda *_args, **_kwargs: Connection(cold)
    )
    with telegram_rolling_readback(
        trial.provider(alternate=cold), workspace, identity, fresh_server_confirmed=True
    ) as target:
        record = reconcile_rolling_object(
            workspace, identity, target, candidate, storage=_storage()
        )
        assert (
            record.state is RollingObjectState.VERIFIED
            and record.attempt == in_doubt.attempt
        )
    assert cold.calls["sendDocument"] == 0

    monkeypatch.setattr(
        telegram_api, "HTTPConnection", lambda *_args, **_kwargs: Connection(source)
    )
    with telegram_rolling_upload(upload, identity) as target:
        submit_rolling_metadata(
            workspace,
            identity,
            target,
            trusted_keys=(trial.public,),
            storage=_storage(),
        )
    assert source.calls["sendDocument"] == sends + 2
    assert sum(item.name == document.name for item in source.remote.values()) == 1
