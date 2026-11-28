"""Offline integrity and storage checks for the optional TDLib verifier."""

import hashlib
from pathlib import Path
from uuid import uuid4

import pytest
from test_telegram_storage import BOT_ID, CHAT_ID, MOCK_URL

from telega_backup.catalog import TelegramLocation
from telega_backup.manifests import ArchiveIntegrity
from telega_backup.storage import _directory
from telega_backup.storage_provider import (
    IntegrityError,
    ObjectId,
    ObjectSpec,
    ResourceLimitExceeded,
    TransferCancelled,
    UnsafeStoragePath,
)
from telega_backup.telegram_api import TelegramAPISettings
from telega_backup.telegram_verifier import TDLibTelegramVerifier


@pytest.mark.parametrize(
    "outcome",
    ["valid", "uploader-reference", "wrong-bytes", "outside", "cache-limit", "cancel"],
)
def test_native_verifier_requires_scoped_verified_download(
    tmp_path: Path, outcome: str
) -> None:
    content = b"independent encrypted fixture"
    spec = ObjectSpec(
        ObjectId(uuid4()),
        ArchiveIntegrity(len(content), hashlib.sha256(content).hexdigest()),
    )
    location = TelegramLocation(
        CHAT_ID, 12, BOT_ID, "upload_reference", "shared_unique"
    )
    files = tmp_path / "files"
    docs = files / "documents"
    files.mkdir(mode=0o700)
    docs.mkdir(mode=0o700)
    cached = docs / "document.bin"
    calls = []

    class Client:
        def call(self, method, cancelled=None, **values):
            calls.append(method)
            if method == "getMessage":
                assert values == {"chat_id": CHAT_ID, "message_id": 12 << 20}
                return {
                    "chat_id": CHAT_ID,
                    "id": 12 << 20,
                    "content": {
                        "@type": "messageDocument",
                        "document": {
                            "file_name": f"{spec.object_id}.bin",
                            "document": {
                                "id": 7,
                                "size": len(content),
                                "remote": {
                                    "id": "upload_reference"
                                    if outcome == "uploader-reference"
                                    else "verify_reference",
                                    "unique_id": "shared_unique",
                                },
                                "local": {"is_downloading_completed": False},
                            },
                        },
                    },
                }
            if method == "downloadFile":
                assert values["file_id"] == 7 and values["limit"] == len(content)
                if outcome == "cancel":
                    raise TransferCancelled("Synthetic download cancellation.")
                cached.write_bytes(
                    b"x" * len(content) if outcome == "wrong-bytes" else content
                )
                cached.chmod(0o600)
                return {
                    "id": 7,
                    "local": {
                        "is_downloading_completed": True,
                        "path": str(
                            tmp_path / "outside.bin" if outcome == "outside" else cached
                        ),
                    },
                }
            if method == "deleteFile":
                assert values == {"file_id": 7}
                cached.unlink()
                return {"@type": "ok"}
            assert method == "cancelDownloadFile" and values == {
                "file_id": 7,
                "only_if_pending": False,
            }
            return {"@type": "ok"}

    settings = TelegramAPISettings(MOCK_URL, CHAT_ID, f"{BOT_ID + 1}:" + "a" * 35)
    limit = 1 if outcome == "cache-limit" else 128 * 1024
    with _directory(tmp_path) as state, _directory(files) as scope:
        verifier = TDLibTelegramVerifier(
            Client(), settings, files, state, scope, state, limit
        )
        if outcome == "valid":
            with verifier.read(spec, location, None) as chunks:
                assert b"".join(chunks) == content
            assert cached.exists() and "deleteFile" not in calls
            verifier.release_verified(spec, None)
            assert not cached.exists()
            return
        errors = {
            "outside": UnsafeStoragePath,
            "cache-limit": ResourceLimitExceeded,
            "cancel": TransferCancelled,
        }
        with pytest.raises(errors.get(outcome, IntegrityError)):
            with verifier.read(spec, location, None) as chunks:
                list(chunks)
        with pytest.raises(IntegrityError, match="no matching completed read"):
            verifier.release_verified(spec, None)
    assert "deleteFile" not in calls
    if outcome == "cache-limit":
        assert not calls
    if outcome == "cancel":
        assert calls[-1] == "cancelDownloadFile"
