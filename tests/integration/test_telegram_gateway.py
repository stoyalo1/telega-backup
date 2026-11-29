"""Check the isolated Bot API boundary without contacting Telegram."""

import hashlib
import json
import os
from collections.abc import Iterator
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from test_telegram_storage import BOT_ID, CHAT_ID, MOCK_TOKEN, MOCK_URL

from telega_backup import telegram_gateway
from telega_backup.manifests import (
    ArchiveIntegrity,
    RepositoryId,
    ServerId,
    SnapshotId,
    SnapshotIdentity,
)
from telega_backup.rolling_journal import (
    RollingObject,
    RollingObjectRecord,
    RollingObjectState,
    _TransferJournal,
)
from telega_backup.storage import StagingLayout, StorageManager, StoragePolicy
from telega_backup.storage_provider import ObjectId, ObjectSpec, ResourceLimitExceeded
from telega_backup.telegram_api import (
    TelegramAPISettings,
    TelegramBotAPI,
    TelegramDestinationError,
    TelegramProtocolError,
    TelegramRejected,
    TelegramUploadUncertain,
    _document_preamble,
)
from telega_backup.telegram_deployment import TelegramRollingSettings
from telega_backup.telegram_gateway import TelegramGateway, _Handler, _Rejected


@pytest.fixture
def gateway(tmp_path: Path) -> TelegramGateway:
    for directory in ("outbox", "staging", "staging/workspace"):
        (tmp_path / directory).mkdir(mode=0o700)
    return TelegramGateway(
        TelegramBotAPI(TelegramAPISettings(MOCK_URL, CHAT_ID, MOCK_TOKEN)), tmp_path
    )


@pytest.fixture
def intent(gateway: TelegramGateway) -> Iterator[tuple[dict[str, object], Path]]:
    stage = gateway.transfer / "staging"
    workspace = stage / "workspace"
    storage = StorageManager(
        StoragePolicy(staging_directory=stage, minimum_free_bytes=0)
    )
    identity = SnapshotIdentity(
        RepositoryId(uuid4()), ServerId(uuid4()), SnapshotId(uuid4())
    )
    with (
        _TransferJournal.open(
            workspace, identity, storage, start_origin=uuid4()
        ) as journal,
        storage.job(journal.path / "sealed", layout=StagingLayout.ROLLING) as job,
    ):
        ciphertext = b"synthetic encrypted part fixture"
        identifier = ObjectId(uuid4())
        item = RollingObject(
            ObjectSpec(
                identifier,
                ArchiveIntegrity(
                    len(ciphertext), hashlib.sha256(ciphertext).hexdigest()
                ),
            ),
            uuid4(),
            uuid4(),
        )
        part = job.path.joinpath(*item.path)
        job.path.mkdir(mode=0o700)
        part.parent.parent.mkdir(mode=0o700)
        part.parent.mkdir(mode=0o700)
        part.write_bytes(ciphertext)
        part.chmod(0o600)
        part = part.resolve(strict=True)
        record = RollingObjectRecord(item, uuid4(), RollingObjectState.ATTEMPTING)
        journal.set_head(replace(journal.head(), staging_job=job.staging_name))
        journal.set_part(record)
        yield (
            {
                "chat_id": CHAT_ID,
                "snapshot": str(identity.snapshot_id),
                "object": str(identifier),
                "job": job.staging_name.removeprefix("job-"),
                "attempt": str(record.attempt),
            },
            part,
        )


@pytest.mark.parametrize("outcome", ["success", "rejected", "uncertain", "changed"])
def test_outbox_leases_only_the_checked_inode(
    gateway: TelegramGateway,
    intent: tuple[dict[str, object], Path],
    outcome: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request, source = intent
    name = f"{request['object']}.bin"
    published = gateway.transfer / "outbox" / name
    original = source.read_bytes()

    def upstream(method, body, content_type, size, cancelled, *, upload):
        assert (
            method == "sendDocument" and upload and content_type == "application/json"
        )
        encoded = b"".join(body())
        assert len(encoded) == size
        assert json.loads(encoded) == {
            "chat_id": CHAT_ID,
            "document": f"file:///telegram/outbox/{name}",
            "disable_notification": True,
        }
        assert published.samefile(source) and published.read_bytes() == original
        assert published.stat().st_nlink == 2
        if outcome == "uncertain":
            raise TelegramUploadUncertain("Mocked connection lost.")
        if outcome == "rejected":
            raise TelegramRejected(400)
        if outcome == "changed":
            source.write_bytes(b"q" * len(original))
        return {
            "chat": {"id": CHAT_ID, "type": "channel"},
            "message_id": 17,
            "document": {
                "file_id": "simulated",
                "file_unique_id": "same_document",
                "file_size": len(original),
                "file_name": name,
            },
        }

    monkeypatch.setattr(gateway.api, "_request", upstream)
    if outcome == "success":
        assert gateway.json("sendStagedDocument", request)["message_id"] == 17
    elif outcome == "rejected":
        with pytest.raises(TelegramRejected):
            gateway.json("sendStagedDocument", request)
    else:
        with pytest.raises(OSError, match="needs reconciliation"):
            gateway.json("sendStagedDocument", request)
        assert published.samefile(source)
        with pytest.raises(_Rejected, match="unresolved outbox"):
            gateway.json("sendStagedDocument", request)
    assert source.is_file()
    assert published.exists() is (outcome in ("uncertain", "changed"))


@pytest.mark.parametrize(
    "alteration",
    ["symlink", "hardlink", "digest", "substitute", "job", "attempt", "path"],
)
def test_outbox_rejects_untrusted_paths_and_substituted_bytes(
    gateway: TelegramGateway,
    intent: tuple[dict[str, object], Path],
    alteration: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request, source = intent
    original = source.read_bytes()
    unrelated = gateway.transfer / "unrelated"
    unrelated.write_bytes(original)
    unrelated.chmod(0o600)

    def upstream(*args, **kwargs):
        pytest.fail("An unsafe source reached the Bot API.")

    monkeypatch.setattr(gateway.api, "_request", upstream)
    if alteration == "symlink":
        source.unlink()
        source.symlink_to(unrelated)
    elif alteration == "hardlink":
        source.unlink()
        source.hardlink_to(unrelated)
    elif alteration == "digest":
        source.write_bytes(b"z" * len(original))
    elif alteration == "substitute":
        link = os.link

        def swap(name, alias, **options):
            source.unlink()
            source.write_bytes(original)
            source.chmod(0o600)
            link(name, alias, **options)

        monkeypatch.setattr(telegram_gateway.os, "link", swap)
    else:
        request[alteration] = str(uuid4()) if alteration != "path" else str(unrelated)
    with pytest.raises(_Rejected):
        gateway.json("sendStagedDocument", request)
    assert not list((gateway.transfer / "outbox").iterdir())
    assert unrelated.read_bytes() == original


def test_http_gateway_rejects_raw_paths_and_does_not_log_credentials(
    gateway: TelegramGateway,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
) -> None:
    monkeypatch.setattr(
        gateway.api,
        "_request",
        lambda *args, **kw: pytest.fail("Unexpected forwarding"),
    )
    for token, method, body in (
        (
            MOCK_TOKEN,
            "sendDocument",
            {"chat_id": CHAT_ID, "document": "file:///run/secrets/key"},
        ),
        (
            MOCK_TOKEN,
            "pinChatMessage",
            {"chat_id": CHAT_ID, "message_id": 1, "disable_notification": True},
        ),
        (MOCK_TOKEN, "deleteMessage", {"chat_id": CHAT_ID, "message_id": 1}),
        (MOCK_TOKEN, "getChat", {"chat_id": CHAT_ID + 1}),
        ("unapproved-token", "getMe", {}),
    ):
        data = json.dumps(body).encode("ascii")
        packet = (
            f"POST /bot{token}/{method} HTTP/1.0\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(data)}\r\n\r\n"
        ).encode("ascii") + data
        reply = bytearray()
        connection = SimpleNamespace(
            makefile=lambda *_args: BytesIO(packet),
            settimeout=lambda _timeout: None,
            sendall=reply.extend,
        )
        _Handler(connection, ("127.0.0.1", 1), SimpleNamespace(gateway=gateway))
        assert reply.startswith(b"HTTP/1.0 400 ") and MOCK_TOKEN.encode() not in reply
    assert capsys.readouterr() == ("", "")


def test_gateway_reframes_the_multipart_fallback(
    gateway: TelegramGateway,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    boundary = uuid4().hex
    name = f"{uuid4()}.bin"
    payload = f"fixture\r\n--{boundary}\r\nextra".encode()
    end = f"\r\n--{boundary}--\r\n".encode()
    body = _document_preamble(boundary, CHAT_ID, name) + payload + end

    def upstream(method, chunks, kind, size, cancelled, *, upload):
        assert method == "sendDocument" and upload
        outbound = kind.split("=")[1]
        assert outbound != boundary
        encoded = b"".join(chunks())
        assert encoded == (
            _document_preamble(outbound, CHAT_ID, name)
            + payload
            + f"\r\n--{outbound}--\r\n".encode()
        )
        assert size == len(encoded)
        return True

    monkeypatch.setattr(gateway.api, "_request", upstream)
    assert gateway.multipart(
        f"multipart/form-data; boundary={boundary}", BytesIO(body), len(body)
    )


def test_guarded_multipart_rejects_an_upstream_boundary_spanning_chunks(
    gateway: TelegramGateway,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chosen = uuid4()
    monkeypatch.setattr("telega_backup.telegram_api.uuid4", lambda: chosen)
    monkeypatch.setattr(
        gateway.api,
        "_request",
        lambda _method, chunks, *_args, **_kw: b"".join(chunks()),
    )
    malicious = b"--" + chosen.hex.encode()
    with pytest.raises(TelegramProtocolError, match="Invalid document framing"):
        gateway.api._send_multipart(
            f"{chosen}.bin",
            len(malicious),
            lambda: (malicious[:9], malicious[9:]),
            None,
            guard=True,
        )


def test_rolling_settings_validate_secret_sources_and_limits(tmp_path: Path) -> None:
    verifier_token = MOCK_TOKEN.replace(str(BOT_ID), str(BOT_ID + 1), 1)
    protected = tmp_path / "bot"
    protected.write_text(verifier_token)
    protected.chmod(0o600)
    environment = {
        "TELEGA_TELEGRAM_ENDPOINT": MOCK_URL,
        "TELEGRAM_CHAT_ID": str(CHAT_ID),
        "TELEGRAM_BOT_TOKEN": MOCK_TOKEN,
        "TELEGRAM_VERIFIER_BOT_TOKEN_FILE": str(protected),
        "TELEGRAM_API_ID": "8342",
        "TELEGRAM_API_HASH": "a" * 32,
        "TELEGA_TELEGRAM_UPLOAD_MODE": "outbox",
        "TELEGA_ROLLING_PART_BYTES": "8388608",
        "TELEGA_ROLLING_STAGING_BYTES": "25165824",
    }
    settings = TelegramRollingSettings.from_environment(environment)
    assert settings.verifier.bot_id == BOT_ID + 1
    assert settings.uploader.upload_mode == "outbox"
    assert settings.rolling.buffer_limit == 24 * 1024 * 1024
    assert settings.maximum_verifier_cache_bytes == 16 * 1024 * 1024
    assert all(
        secret not in repr(settings)
        for secret in (verifier_token, MOCK_TOKEN, environment["TELEGRAM_API_HASH"])
    )
    api_hash = tmp_path / "hash"
    api_hash.write_text(environment["TELEGRAM_API_HASH"])
    api_hash.chmod(0o600)
    with pytest.raises(TelegramDestinationError, match="one source for the API hash"):
        TelegramRollingSettings.from_environment(
            {**environment, "TELEGRAM_API_HASH_FILE": str(api_hash)}
        )
    files = {
        **environment,
        "TELEGRAM_API_HASH_FILE": str(api_hash),
        "TELEGRAM_API_HASH": "",
    }
    assert TelegramRollingSettings.from_environment(files) == settings
    with pytest.raises(TelegramDestinationError, match="Select one source"):
        TelegramRollingSettings.from_environment(
            {**environment, "TELEGRAM_VERIFIER_BOT_TOKEN": verifier_token}
        )
    with pytest.raises(ResourceLimitExceeded, match="verifier headroom"):
        TelegramRollingSettings.from_environment(
            {**environment, "TELEGA_VERIFIER_CACHE_BYTES": "2048"}
        )
    protected.write_text(MOCK_TOKEN)
    with pytest.raises(TelegramDestinationError, match="distinct Telegram bots"):
        TelegramRollingSettings.from_environment(environment)
