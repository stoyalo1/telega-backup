"""Verify Telegram behavior with scripted responses and disposable age snapshots."""

import hashlib
import json
import os
import random
import shutil
import subprocess
import traceback
from collections import Counter, defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from telega_backup import telegram_api
from telega_backup.archive_parts import DEFAULT_PART_SIZE
from telega_backup.manifests import (
    ArchiveIntegrity,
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
from telega_backup.snapshot_capture import capture_snapshot
from telega_backup.snapshot_transfer import upload_snapshot
from telega_backup.storage import StorageManager, StoragePolicy
from telega_backup.storage_provider import (
    AlreadyExists,
    IntegrityError,
    MetadataObject,
    ObjectId,
    ObjectNotFound,
    ProviderError,
    ResourceLimitExceeded,
    SnapshotEnvelope,
    StorageProvider,
    TransferCancelled,
    TransferState,
    UnsafeStoragePath,
    metadata_object_id,
)
from telega_backup.telegram_api import (
    MAX_TELEGRAM_OBJECT_BYTES,
    TelegramAPISettings,
    TelegramBotAPI,
    TelegramDestinationError,
    TelegramProtocolError,
    TelegramRateLimited,
    TelegramRejected,
    TelegramUnavailable,
    TelegramUploadUncertain,
)
from telega_backup.telegram_storage import (
    TelegramSnapshotReceipt,
    TelegramStorageProvider,
    TelegramVerification,
)

BOT_ID = 348973
CHAT_ID = -1000000000123
MOCK_TOKEN = str(BOT_ID) + ":" + "T" * 35
MOCK_URL = "http://mock-telegram:8081"


class Reply:
    def __init__(self, status: int, payload: dict | bytes) -> None:
        self.status = status
        self.body = (
            json.dumps(payload).encode() if isinstance(payload, dict) else payload
        )

    def __enter__(self):
        return self

    def __exit__(self, *_arguments) -> None:
        pass

    def read(self, size: int) -> bytes:
        return self.body[:size]


@dataclass(frozen=True)
class Document:
    number: int
    name: str
    content: bytes

    @property
    def fields(self) -> dict:
        return {
            "file_id": f"download_{self.number}",
            "file_unique_id": f"unique_{self.number}",
            "file_size": len(self.content),
            "file_name": self.name,
        }


class Server:
    def __init__(self, cache: Path, remote: dict[str, Document] | None = None) -> None:
        self.cache = cache
        self.cache.mkdir(mode=0o700)
        self.marker = cache / ".telega-cache-id"
        self.marker.write_text(f"{uuid4()}\n")
        self.marker.chmod(0o600)
        self.remote = {} if remote is None else remote
        self.calls: Counter[str] = Counter()
        self.inject = defaultdict(deque)
        self.after_upload = None
        self.override_path = None
        self.cache_content = None
        self.requested_files = []
        self.upload_bodies = []
        self.upload_chunk_sizes = []
        self.chat = {"id": CHAT_ID, "type": "channel"}
        self.posting = True
        self.pin_rights = False
        self.member_status = "administrator"
        self.pinned: Document | None = None
        self.connect_failures = 0
        self.peer_address = "127.0.0.1"

    def dispatch(
        self, method: str, chunks: list[bytes], headers: dict[str, str]
    ) -> Reply | BaseException:
        data = b"".join(chunks)
        assert len(data) == int(headers["Content-Length"])
        if method == "sendDocument":
            self.upload_chunk_sizes.extend(map(len, chunks[1:-1]))
            self.upload_bodies.append(data)
        if self.inject[method]:
            return self.inject[method].popleft()
        if method == "getMe":
            return _ok({"id": BOT_ID, "is_bot": True})
        if method == "getChat":
            assert json.loads(data) == {"chat_id": CHAT_ID}
            chat = dict(self.chat)
            if self.pinned is not None:
                chat["pinned_message"] = {
                    "message_id": self.pinned.number,
                    "chat": self.chat,
                    "document": self.pinned.fields,
                }
            return _ok(chat)
        if method == "getChatMember":
            assert json.loads(data) == {"chat_id": CHAT_ID, "user_id": BOT_ID}
            return _ok(
                {
                    "status": self.member_status,
                    "user": {"id": BOT_ID, "is_bot": True},
                    "can_post_messages": self.posting,
                    "can_edit_messages": self.pin_rights,
                }
            )
        if method == "pinChatMessage":
            assert self.pin_rights
            arguments = json.loads(data)
            assert arguments["chat_id"] == CHAT_ID
            assert arguments["disable_notification"] is True
            self.pinned = self.remote[f"download_{arguments['message_id']}"]
            return Reply(200, {"ok": True, "result": True})
        if method == "sendDocument":
            assert f"\r\n\r\n{CHAT_ID}\r\n".encode() in chunks[0]
            name = chunks[0].split(b'filename="', 1)[1].split(b'"', 1)[0].decode()
            document = Document(len(self.remote) + 1, name, b"".join(chunks[1:-1]))
            self.remote[document.fields["file_id"]] = document
            if self.after_upload is not None:
                return self.after_upload(document)
            return _ok(
                {
                    "message_id": document.number,
                    "chat": self.chat,
                    "document": document.fields,
                }
            )
        assert method == "getFile"
        identifier = json.loads(data)["file_id"]
        assert identifier.startswith("download_")
        self.requested_files.append(identifier)
        document = self.remote[identifier]
        path = self.cache / document.name
        if not path.exists() and not path.is_symlink():
            content = (
                document.content
                if self.cache_content is None
                else self.cache_content(document)
            )
            path.write_bytes(content)
            path.chmod(0o600)
        result = {
            **document.fields,
            "file_path": f"/telegram/files/{MOCK_TOKEN}/documents/{document.name}",
        }
        if self.override_path is not None:
            result["file_path"] = self.override_path
        return _ok(result)


class Connection:
    def __init__(self, server: Server) -> None:
        self.server = server
        self.response = None
        self.sock = self

    def getpeername(self) -> tuple[str, int]:
        return self.server.peer_address, 8081

    def settimeout(self, _timeout: float) -> None:
        pass

    def connect(self) -> None:
        if self.server.connect_failures:
            self.server.connect_failures -= 1
            raise OSError("Synthetic connection failure")

    def request(
        self, verb: str, path: str, *, body: Iterable[bytes], headers: dict[str, str]
    ) -> None:
        assert verb == "POST"
        assert path.startswith("/bot" + MOCK_TOKEN + "/")
        method = path.rsplit("/", 1)[1]
        self.server.calls[method] += 1
        self.response = self.server.dispatch(method, list(body), headers)

    def getresponse(self) -> Reply:
        if isinstance(self.response, BaseException):
            raise self.response
        assert self.response is not None
        return self.response

    def close(self) -> None:
        pass


def _ok(value: dict) -> Reply:
    return Reply(200, {"ok": True, "result": value})


def _rate_limit(seconds: int) -> Reply:
    return Reply(
        429, {"ok": False, "error_code": 429, "parameters": {"retry_after": seconds}}
    )


def _run(*args: str | Path, data: bytes | None = None) -> bytes:
    return subprocess.run(
        args, input=data, capture_output=True, check=True, timeout=15
    ).stdout


@dataclass(frozen=True)
class Trial:
    source: Path
    signing: Path
    recovery: Path
    public: Path
    index: TransportIndex
    server: Server
    staging: Path
    waits: list[float]

    @property
    def identity(self) -> SnapshotIdentity:
        return self.index.identity

    @property
    def envelope(self) -> SnapshotEnvelope:
        return SnapshotEnvelope(
            *(
                (self.source / name).read_bytes()
                for name in (
                    "transport.json",
                    "transport.json.minisig",
                    "snapshot.json.age",
                )
            )
        )

    @property
    def first_part(self) -> Path:
        archive = self.index.archives[0]
        return (
            self.source
            / str(archive.component_id)
            / str(archive.archive_id)
            / f"{archive.parts[0].part_id}.part"
        )

    def provider(
        self, *, alternate: Server | None = None, **options
    ) -> TelegramStorageProvider:
        return TelegramStorageProvider(
            TelegramBotAPI(
                TelegramAPISettings(
                    MOCK_URL, CHAT_ID, MOCK_TOKEN, maximum_retry_after=5
                )
            ),
            cache_directory=(alternate or self.server).cache,
            staging_directory=self.staging,
            storage=options.pop("storage", _storage()),
            **options,
        )


def _storage(**limits) -> StorageManager:
    return StorageManager(
        StoragePolicy(minimum_free_bytes=0, buffer_size=256, **limits)
    )


@pytest.fixture
def trial(
    tmp_path: Path, synthetic_source: Path, monkeypatch: pytest.MonkeyPatch
) -> Trial:
    for tool in ("tar", "zstd", "age", "age-keygen", "minisign"):
        if shutil.which(tool) is None:
            pytest.fail(f"Telegram storage tests require {tool}.")
    server = Server(tmp_path / "cache")
    waits = []
    monkeypatch.setattr(
        telegram_api, "HTTPConnection", lambda *_args, **_kwargs: Connection(server)
    )
    monkeypatch.setattr(
        telegram_api, "_retry_wait", lambda seconds, _cancelled: waits.append(seconds)
    )
    monkeypatch.setattr(
        telegram_api, "_wait_for_response", lambda _socket, _timeout, _cancelled: None
    )
    keys = tmp_path / "disposable"
    keys.mkdir(mode=0o700)
    signing, public, recovery = (
        keys / name for name in ("signing", "public", "recovery")
    )
    _run("minisign", "-G", "-W", "-s", signing, "-p", public)
    _run("age-keygen", "-o", recovery)
    recipient = _run("age-keygen", "-y", recovery).decode().strip()
    (synthetic_source / "object.bin").write_bytes(
        random.Random(415).randbytes(30 * 1024)
    )
    component = ComponentManifest(
        ComponentId(uuid4()), "application", SourceMetadata(str(synthetic_source)), ()
    )
    draft = SnapshotManifest(
        SnapshotIdentity(RepositoryId(uuid4()), ServerId(uuid4()), SnapshotId(uuid4())),
        BackupState.DRAFT,
        BackupTimestamps(datetime.now(UTC)),
        (component,),
    )
    source = tmp_path / "snapshot"
    index = capture_snapshot(
        draft,
        source,
        signing_key=signing,
        signing_public_key=public,
        recipients=(recipient,),
        part_size=8192,
        storage=_storage(),
    )
    stage = tmp_path / "spool"
    stage.mkdir(mode=0o700)
    return Trial(source, signing, recovery, public, index, server, stage, waits)


def _publish(trial: Trial, provider: StorageProvider, **options) -> TransportIndex:
    return upload_snapshot(
        provider, trial.source, trusted_keys=(trial.public,), **options
    )


def test_upload_download_existing_format_and_receipts(trial: Trial) -> None:
    recorded = []
    progress = []
    provider = trial.provider(record_receipt=recorded.append)
    assert not any(
        (
            provider.capabilities.directory_listing,
            provider.capabilities.atomic_snapshot_publication,
            provider.capabilities.object_deletion,
            provider.capabilities.resumable_transfers,
        )
    )
    assert _publish(trial, provider, progress=progress.append) == trial.index
    phases = [item.state for item in progress if item.object_id is None]
    assert phases[0] is TransferState.VERIFYING
    assert phases[-2:] == [TransferState.VERIFIED, TransferState.COMPLETE]
    assert max(trial.server.upload_chunk_sizes) <= 256
    assert all(
        document.name.endswith(".bin") and "/" not in document.name
        for document in trial.server.remote.values()
    )
    assert all(
        item.verification is TelegramVerification.CACHED
        for item in provider.acknowledged_objects(trial.identity)
    )
    assert TelegramVerification.ACKNOWLEDGED in {item.verification for item in recorded}
    receipt = provider.snapshot_receipt(trial.identity)
    assert len(receipt.objects) == 3 + len(trial.index.archives[0].parts)
    assert all(
        item.chat_id == CHAT_ID and item.file.file_id != item.file.file_unique_id
        for item in receipt.objects
    )
    saved = json.loads(json.dumps(receipt.to_dict()))
    reopened = trial.provider(receipts=(TelegramSnapshotReceipt.from_dict(saved),))
    assert tuple(
        reopened.discover_snapshots(
            trial.identity.repository_id,
            trial.identity.server_id,
            trusted_keys=(trial.public,),
        )
    ) == (trial.identity,)
    with reopened.open_snapshot(trial.identity, trusted_keys=(trial.public,)) as reader:
        assert reader.index == trial.index
        index_id = metadata_object_id(trial.identity, MetadataObject.INDEX)
        with reader.download_object(index_id) as chunks:
            assert b"".join(chunks) == trial.envelope.index
        archive = trial.index.archives[0]
        ciphertext = bytearray()
        for part in archive.parts:
            with reader.download_object(ObjectId(part.part_id)) as chunks:
                for chunk in chunks:
                    assert len(chunk) <= 256
                    ciphertext += chunk
        assert hashlib.sha256(ciphertext).hexdigest() == archive.ciphertext.sha256
        compressed = _run(
            "age", "--decrypt", "-i", trial.recovery, data=bytes(ciphertext)
        )
        tar = _run("zstd", "-dc", data=compressed)
        assert _run("tar", "-xOf", "-", "./object.bin", data=tar) == random.Random(
            415
        ).randbytes(30 * 1024)
        with pytest.raises(ProviderError, match="entire"):
            with reader.download_object(index_id) as chunks:
                next(chunks)
    assert set(trial.server.calls) == {
        "getMe",
        "getChat",
        "getChatMember",
        "sendDocument",
        "getFile",
    }
    assert not list(trial.staging.rglob("payload"))


@pytest.mark.parametrize("bad", ["channel-id", "public", "group", "membership"])
def test_incorrect_destination_sends_no_documents(trial: Trial, bad: str) -> None:
    if bad == "channel-id":
        trial.server.chat["id"] = CHAT_ID - 1
    elif bad == "public":
        trial.server.chat["active_usernames"] = ["public_fixture"]
    elif bad == "group":
        trial.server.chat["type"] = "supergroup"
    else:
        trial.server.posting = False
    with pytest.raises(TelegramDestinationError):
        _publish(trial, trial.provider())
    assert trial.server.calls["sendDocument"] == 0


def test_public_peer_is_rejected_before_the_token_is_sent(trial: Trial) -> None:
    trial.server.peer_address = "8.8.8.8"
    with pytest.raises(TelegramDestinationError, match="private address"):
        _publish(trial, trial.provider())
    assert not trial.server.calls


def test_signed_manifest_must_be_age_and_bad_source_is_not_uploaded(
    trial: Trial, tmp_path: Path
) -> None:
    bad = b"fixture plaintext within a signed transport declaration"
    index = replace(
        trial.index,
        encrypted_manifest=ArchiveIntegrity(len(bad), hashlib.sha256(bad).hexdigest()),
    )
    message = tmp_path / "bad-index"
    message.write_bytes(index.to_json().encode())
    signed = tmp_path / "bad-signature"
    _run("minisign", "-S", "-q", "-s", trial.signing, "-m", message, "-x", signed)
    envelope = SnapshotEnvelope(message.read_bytes(), signed.read_bytes(), bad)
    with pytest.raises(IntegrityError, match="age format"):
        with trial.provider().begin_upload(
            index.identity, envelope, trusted_keys=(trial.public,)
        ):
            pytest.fail("The signed plaintext manifest entered an upload")
    assert trial.server.calls["sendDocument"] == 0
    trial.first_part.write_bytes(b"p" * trial.first_part.stat().st_size)
    with pytest.raises(IntegrityError, match="age header"):
        _publish(trial, trial.provider())
    assert trial.server.calls["sendDocument"] == 3
    assert all(doc.content != bad for doc in trial.server.remote.values())


@pytest.mark.parametrize(
    "problem",
    ["json", "wrong-size", "wrong-chat", "wrong-name", "status-5xx", "no-ack"],
)
def test_ambiguous_upload_is_never_retried(trial: Trial, problem: str) -> None:
    def fail(document: Document):
        result = {
            "message_id": document.number,
            "chat": dict(trial.server.chat),
            "document": document.fields,
        }
        if problem == "json":
            return Reply(200, b"{bad json")
        if problem == "wrong-size":
            result["document"]["file_size"] += 1
        elif problem == "wrong-chat":
            result["chat"]["id"] -= 1
        elif problem == "wrong-name":
            result["document"]["file_name"] = "different.bin"
        elif problem == "status-5xx":
            return Reply(503, b"error")
        elif problem == "no-ack":
            return TimeoutError(
                f"Synthetic timed out URL /bot{MOCK_TOKEN}/sendDocument"
            )
        return _ok(result)

    trial.server.after_upload = fail
    provider = trial.provider()
    progress = []
    with pytest.raises(TelegramUploadUncertain) as failure:
        _publish(trial, provider, progress=progress.append)
    assert trial.server.calls["sendDocument"] == 1
    assert trial.waits == []
    assert progress[-1].state is TransferState.UNCERTAIN
    assert MOCK_TOKEN not in "".join(traceback.format_exception(failure.value))
    with pytest.raises(ObjectNotFound):
        provider.snapshot_receipt(trial.identity)
    with pytest.raises(AlreadyExists):
        _publish(trial, provider)
    assert trial.server.calls["sendDocument"] == 1


def test_rate_limit_retries_replay_only_explicit_rejection(trial: Trial) -> None:
    trial.server.inject["sendDocument"].append(_rate_limit(3))
    provider = trial.provider()
    _publish(trial, provider)
    assert trial.waits == [3]
    assert trial.server.upload_bodies[0] == trial.server.upload_bodies[1]
    assert len(trial.server.upload_bodies) == len(trial.server.remote) + 1


@pytest.mark.parametrize(("seconds", "attempts"), [(100, 1), (2, 3)])
def test_rate_limit_budget_is_bounded(
    trial: Trial, seconds: int, attempts: int
) -> None:
    trial.server.inject["sendDocument"].extend(_rate_limit(seconds) for _ in range(5))
    with pytest.raises(TelegramRateLimited) as error:
        _publish(trial, trial.provider())
    assert error.value.retry_after == seconds
    assert trial.server.calls["sendDocument"] == attempts
    assert trial.waits == [seconds] * (attempts - 1)
    assert not trial.server.remote


def test_permanent_api_errors_hide_upstream_text(trial: Trial) -> None:
    trial.server.inject["sendDocument"].append(
        Reply(
            403,
            {
                "ok": False,
                "error_code": 403,
                "description": f"Rejected /bot{MOCK_TOKEN}",
            },
        )
    )
    with pytest.raises(TelegramRejected) as error:
        _publish(trial, trial.provider())
    assert error.value.code == 403
    assert error.value.details == {
        "method": "sendDocument",
        "http_status": 403,
        "description": "Telegram response description omitted.",
    }
    assert MOCK_TOKEN not in "".join(traceback.format_exception(error.value))
    assert trial.server.calls["sendDocument"] == 1 and not trial.server.remote


def test_get_file_rejection_preserves_safe_api_details(trial: Trial) -> None:
    description = "Bad Request: wrong file_id or the file is temporarily unavailable"
    trial.server.inject["getFile"].append(
        Reply(400, {"ok": False, "error_code": 400, "description": description})
    )
    with pytest.raises(TelegramRejected) as error:
        trial.provider()._api.get_file(
            telegram_api.TelegramFile("download_fixture", "unique_fixture", 1024), None
        )
    assert error.value.details == {
        "method": "getFile",
        "http_status": 400,
        "description": description,
    }
    assert trial.server.calls["getFile"] == 1


def test_server_document_subdirectory_maps_to_the_shared_view() -> None:
    from telega_backup.telegram_storage import _document_name

    assert (
        _document_name(
            "/telegram/files/documents/object.bin", "/telegram/files", MOCK_TOKEN
        )
        == "object.bin"
    )


def test_connection_failures_and_idempotent_reads_have_a_retry_budget(
    trial: Trial,
) -> None:
    trial.server.connect_failures = 1
    trial.server.inject["getFile"].append(ConnectionResetError("Mock interrupted read"))
    provider = trial.provider()
    _publish(trial, provider)
    assert trial.waits == [0.25, 0.25]
    trial.server.inject["getFile"].extend(
        TimeoutError("Mock file retrieval timeout") for _ in range(8)
    )
    prior = trial.server.calls["getFile"]
    with pytest.raises(TelegramUnavailable):
        with provider.open_snapshot(trial.identity, trusted_keys=(trial.public,)):
            pytest.fail("Timed-out file retrieval unexpectedly succeeded")
    assert trial.server.calls["getFile"] - prior == 3


@pytest.mark.parametrize(
    "problem", ["wrong-unique-id", "wrong-file-size", "short-cache", "modified-cache"]
)
def test_wrong_file_metadata_and_cached_bytes_never_publish(
    trial: Trial, problem: str
) -> None:
    if problem.startswith("wrong"):
        trial.server.inject["getFile"].append(
            _ok(
                {
                    "file_id": "download_1",
                    "file_unique_id": "unrelated"
                    if problem == "wrong-unique-id"
                    else "unique_1",
                    "file_size": 1
                    if problem == "wrong-file-size"
                    else len(trial.envelope.index),
                    "file_path": "/telegram/documents/object.bin",
                }
            )
        )
        error = TelegramProtocolError
    else:
        trial.server.cache_content = lambda document: (
            document.content[:-1]
            if problem == "short-cache"
            else b"x" + document.content[1:]
        )
        error = IntegrityError
    provider = trial.provider()
    with pytest.raises(error):
        _publish(trial, provider)
    assert all(
        item.verification is TelegramVerification.ACKNOWLEDGED
        for item in provider.acknowledged_objects(trial.identity)
    )
    with pytest.raises(ObjectNotFound):
        provider.snapshot_receipt(trial.identity)


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "documents/object.bin",
        "/telegram/documents/../hidden",
        "/telegram/documents/%2e%2e",
        "/telegram/files/another-bot/documents/file.bin",
        "/telegram/documents//object.bin",
        "/telegram/documents/file\0.bin",
        "/telegram/files/documents/../hidden",
        "/telegram/files/documents/nested/file.bin",
    ],
)
def test_unsafe_api_paths_are_rejected(trial: Trial, path: str) -> None:
    trial.server.override_path = path
    with pytest.raises(UnsafeStoragePath):
        _publish(trial, trial.provider())


def test_cache_links_fail_and_outside_file_is_preserved(
    trial: Trial, tmp_path: Path
) -> None:
    provider = trial.provider()
    _publish(trial, provider)
    first = next(iter(trial.server.remote.values()))
    local = trial.server.cache / first.name
    outside = tmp_path / "sentinel"
    outside.write_bytes(first.content)
    outside.chmod(0o600)
    local.unlink()
    local.symlink_to(outside)
    with pytest.raises(UnsafeStoragePath):
        with provider.open_snapshot(trial.identity, trusted_keys=(trial.public,)):
            pytest.fail("A linked document entered recovery")
    assert outside.read_bytes() == first.content and local.is_symlink()


def test_cancellation_before_send_and_mid_upload(trial: Trial) -> None:
    with pytest.raises(TransferCancelled):
        _publish(trial, trial.provider(), cancelled=lambda: True)
    assert not trial.server.calls
    interrupted = False

    def progress(event) -> None:
        nonlocal interrupted
        if event.object_id is not None and event.bytes_processed:
            interrupted = True

    with pytest.raises(TelegramUploadUncertain):
        _publish(
            trial, trial.provider(), cancelled=lambda: interrupted, progress=progress
        )
    assert trial.server.calls["sendDocument"] == 1
    assert not trial.waits


def test_download_cancellation_never_completes_object(trial: Trial) -> None:
    provider = trial.provider()
    _publish(trial, provider)
    aborted = False
    states = []

    def progress(event) -> None:
        nonlocal aborted
        states.append(event.state)
        if event.state is TransferState.DOWNLOADING:
            aborted = True

    with provider.open_snapshot(
        trial.identity,
        trusted_keys=(trial.public,),
        progress=progress,
        cancelled=lambda: aborted,
    ) as read:
        identifier = ObjectId(trial.index.archives[0].parts[0].part_id)
        with (
            pytest.raises(TransferCancelled),
            read.download_object(identifier) as chunks,
        ):
            b"".join(chunks)
    assert (
        states[-1] is TransferState.CANCELLED and TransferState.COMPLETE not in states
    )


def test_object_limits_and_one_object_disk_spool(trial: Trial) -> None:
    trial.provider()._check_size(DEFAULT_PART_SIZE)
    with pytest.raises(ResourceLimitExceeded):
        trial.provider(maximum_object_bytes=MAX_TELEGRAM_OBJECT_BYTES + 1)
    with (
        pytest.raises(ResourceLimitExceeded),
        trial.provider(maximum_object_bytes=512).begin_upload(
            trial.identity, trial.envelope, trusted_keys=(trial.public,)
        ),
    ):
        pytest.fail("An oversized transfer was admitted")
    assert trial.server.calls["sendDocument"] == 0
    first = trial.index.archives[0].parts[0]
    with _storage().job(trial.staging / "budget-fixture"):
        registry = trial.staging / ".telega-staging"
        states = [path.stat() for path in (registry, *registry.rglob("*"))]
        overhead = sum(max(state.st_size, state.st_blocks * 512) for state in states)
    provider = trial.provider(storage=_storage(maximum_staging_bytes=overhead + 1024))
    with (
        pytest.raises(ResourceLimitExceeded),
        provider.begin_upload(
            trial.identity, trial.envelope, trusted_keys=(trial.public,)
        ) as transfer,
    ):
        transfer.upload_object(
            ObjectId(first.part_id), BytesIO(trial.first_part.read_bytes())
        )
    assert trial.server.calls["sendDocument"] == 3
    assert _storage().inspect(trial.staging).abandoned_jobs == 0


def test_cache_space_preflight_blocks_new_documents(
    trial: Trial, monkeypatch: pytest.MonkeyPatch
) -> None:
    fstatvfs = os.fstatvfs

    def full_cache(fd: int):
        current = fstatvfs(fd)
        if Path(os.readlink(f"/proc/self/fd/{fd}")) == trial.server.cache:
            return SimpleNamespace(
                f_bavail=0,
                f_bfree=current.f_bfree,
                f_blocks=current.f_blocks,
                f_frsize=current.f_frsize,
                f_bsize=current.f_bsize,
            )
        return current

    monkeypatch.setattr(os, "fstatvfs", full_cache)
    with pytest.raises(ResourceLimitExceeded, match="Insufficient space"):
        _publish(trial, trial.provider())
    assert trial.server.calls["sendDocument"] == 0


def test_independent_retrieval_requires_distinct_empty_cache(
    trial: Trial, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    warm = trial.provider()
    _publish(trial, warm)
    receipt = warm.snapshot_receipt(trial.identity)
    with pytest.raises(ProviderError, match="distinct, empty"):
        warm.verify_from_cold_server(
            trial.identity, trusted_keys=(trial.public,), fresh_server_confirmed=True
        )
    fresh = Server(tmp_path / "fresh", trial.server.remote)
    cold = trial.provider(alternate=fresh, receipts=(receipt,))
    monkeypatch.setattr(
        telegram_api, "HTTPConnection", lambda *_args, **_kwargs: Connection(fresh)
    )
    with pytest.raises(ProviderError, match="confirmation"):
        cold.verify_from_cold_server(
            trial.identity, trusted_keys=(trial.public,), fresh_server_confirmed=False
        )
    assert not fresh.calls
    result = cold.verify_from_cold_server(
        trial.identity, trusted_keys=(trial.public,), fresh_server_confirmed=True
    )
    assert result.object_verification is TelegramVerification.INDEPENDENT
    assert result.snapshot_verification is TelegramVerification.REMOTE_SNAPSHOT
    assert result.upload_cache_id != result.retrieval_cache_id
    assert len(result.objects) == len(receipt.objects)
    assert set(fresh.requested_files) == set(trial.server.remote)
    assert all(
        item.verification is TelegramVerification.CACHED for item in receipt.objects
    )
    with pytest.raises(ProviderError, match="distinct, empty"):
        cold.verify_from_cold_server(
            trial.identity, trusted_keys=(trial.public,), fresh_server_confirmed=True
        )


def test_credential_settings_and_endpoint_never_render_secrets(tmp_path: Path) -> None:
    credentials = tmp_path / "mock-credential"
    credentials.write_text(MOCK_TOKEN + "\n")
    credentials.chmod(0o600)
    values = {
        "TELEGA_TELEGRAM_ENDPOINT": MOCK_URL,
        "TELEGA_TELEGRAM_CHAT_ID": str(CHAT_ID),
        "TELEGA_TELEGRAM_TOKEN_FILE": str(credentials),
    }
    settings = TelegramAPISettings.from_environment(values)
    assert MOCK_TOKEN not in repr(settings)
    assert MOCK_TOKEN not in repr(TelegramStorageProvider.from_environment(values))
    for url in (
        "http://api.telegram.org:80",
        f"http://{MOCK_TOKEN}@localhost:8081",
        "http://8.8.8.8:8081",
    ):
        with pytest.raises(TelegramDestinationError) as failure:
            TelegramAPISettings(url, CHAT_ID, MOCK_TOKEN)
        assert MOCK_TOKEN not in str(failure.value)
    credentials.chmod(0o644)
    with pytest.raises(TelegramDestinationError, match="private"):
        TelegramAPISettings.from_environment(values)


def test_telegram_settings_accept_standard_values_and_protected_files(
    tmp_path: Path,
) -> None:
    token_file = tmp_path / "bot-token"
    chat_file = tmp_path / "chat-id"
    token_file.write_text(MOCK_TOKEN + "\n")
    chat_file.write_text(f"{CHAT_ID}\n")
    token_file.chmod(0o640)
    chat_file.chmod(0o400)
    base = {"TELEGA_TELEGRAM_ENDPOINT": MOCK_URL}
    files = {
        **base,
        "TELEGRAM_BOT_TOKEN_FILE": str(token_file),
        "TELEGA_TELEGRAM_TOKEN_FILE": str(token_file),
        "TELEGRAM_CHAT_ID_FILE": str(chat_file),
    }
    direct = {
        **base,
        "TELEGRAM_BOT_TOKEN": MOCK_TOKEN,
        "TELEGRAM_CHAT_ID": str(CHAT_ID),
        "TELEGA_TELEGRAM_CHAT_ID": str(CHAT_ID),
    }
    settings = TelegramAPISettings.from_environment(files)
    assert settings == TelegramAPISettings.from_environment(direct)
    assert settings.bot_token == MOCK_TOKEN and settings.chat_id == CHAT_ID
    assert MOCK_TOKEN not in repr(settings) and str(CHAT_ID) not in repr(settings)


@pytest.mark.parametrize(
    "conflict",
    [
        {"TELEGRAM_BOT_TOKEN_FILE": "private-token-path"},
        {"TELEGRAM_CHAT_ID_FILE": "private-chat-path"},
        {"TELEGA_TELEGRAM_CHAT_ID": str(CHAT_ID + 1)},
        {"TELEGA_TELEGRAM_SECRET_CONFLICT": "1"},
    ],
)
def test_telegram_settings_reject_ambiguous_sources(
    conflict: dict[str, str],
) -> None:
    values = {
        "TELEGA_TELEGRAM_ENDPOINT": MOCK_URL,
        "TELEGRAM_BOT_TOKEN": MOCK_TOKEN,
        "TELEGRAM_CHAT_ID": str(CHAT_ID),
        **conflict,
    }
    with pytest.raises(TelegramDestinationError, match="source|Conflicting") as error:
        TelegramAPISettings.from_environment(values)
    for private in (MOCK_TOKEN, str(CHAT_ID), *conflict.values()):
        assert private not in str(error.value)


def test_telegram_settings_reject_conflicting_file_aliases() -> None:
    values = {
        "TELEGA_TELEGRAM_ENDPOINT": MOCK_URL,
        "TELEGRAM_CHAT_ID": str(CHAT_ID),
        "TELEGRAM_BOT_TOKEN_FILE": "private-token-path",
        "TELEGA_TELEGRAM_TOKEN_FILE": "different-private-token-path",
    }
    with pytest.raises(
        TelegramDestinationError, match="Conflicting definitions"
    ) as err:
        TelegramAPISettings.from_environment(values)
    assert "private-token-path" not in str(err.value)


@pytest.mark.parametrize("unsafe", ["group-writable", "symlink", "oversized"])
def test_telegram_settings_require_a_protected_channel_file(
    tmp_path: Path, unsafe: str
) -> None:
    chat_file = tmp_path / "private-chat-file"
    chat_file.write_text(f"{CHAT_ID}\n")
    chat_file.chmod(0o600)
    if unsafe == "group-writable":
        chat_file.chmod(0o660)
    elif unsafe == "symlink":
        link = tmp_path / "linked-private-file"
        link.symlink_to(chat_file)
        chat_file = link
    else:
        chat_file.write_text("1" * 161)
    with pytest.raises(TelegramDestinationError, match="private regular") as error:
        TelegramAPISettings.from_environment(
            {
                "TELEGA_TELEGRAM_ENDPOINT": MOCK_URL,
                "TELEGRAM_BOT_TOKEN": MOCK_TOKEN,
                "TELEGRAM_CHAT_ID_FILE": str(chat_file),
            }
        )
    assert str(chat_file) not in str(error.value)
