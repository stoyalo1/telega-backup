"""Container stages for the owner-authorized Telegram integration drill."""

import argparse
import hashlib
import json
import os
import random
import re
import signal
import stat
import subprocess  # nosec B404
import sys
import tarfile
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from threading import Event
from typing import IO, Never
from uuid import UUID, uuid4

from telega_backup.archive_parts import DEFAULT_PART_SIZE
from telega_backup.catalog import CatalogFreshness, CatalogScope, CatalogVerification
from telega_backup.catalog_recovery import RecoveryConfiguration
from telega_backup.errors import ArchiveError
from telega_backup.manifests import (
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
)
from telega_backup.rolling import (
    RollingPolicy,
    UploadRejected,
    capture_rolling_snapshot,
    finish_rolling_snapshot,
    inspect_rolling_transfer,
)
from telega_backup.rolling_journal import RollingPhase
from telega_backup.rolling_telegram import (
    publish_rolling_telegram_catalog,
    telegram_rolling_readback,
    telegram_rolling_upload,
)
from telega_backup.storage import StorageManager, _directory, check_space
from telega_backup.storage_provider import (
    IntegrityError,
    ObjectNotFound,
    ResourceLimitExceeded,
    TransferUncertain,
)
from telega_backup.telegram_api import (
    TelegramAPISettings,
    TelegramBotAPI,
    TelegramDestinationError,
    TelegramRejected,
    TelegramUnavailable,
)
from telega_backup.telegram_catalog import (
    CatalogPinState,
    TelegramCatalog,
    TelegramCatalogWriter,
)
from telega_backup.telegram_storage import TelegramStorageProvider

_DATA, _CONFIG, _STAGING = Path("/data"), Path("/config"), Path("/staging")
_INPUTS, _CACHE = Path("/run/test-config"), Path("/telegram/documents")
_CASES = {
    "small": (48 * 1024, 32 * 1024),
    "full-part": (DEFAULT_PART_SIZE + 2**21, DEFAULT_PART_SIZE),
}
_LIVE_STAGES = {"upload", "logout", "verify", "recover"}
_INPUT_NAMES = {"api-id", "api-hash", "bot-token", "chat-id"}
_SAMPLES = (
    "app_staging",
    "upload_documents",
    "upload_spool",
    "cold_documents",
    "cold_spool",
)
_MEASURE = Path("/measure")
_INTERVAL_MS = 200
_BUFFER = 1024 * 1024


class _DrillCheck(RuntimeError):
    def __init__(self, code: str) -> None:
        self.code = code


class _Parser(argparse.ArgumentParser):
    def error(self, _message: str) -> Never:
        self.exit(2, "Invalid Telegram drill options. Use --help.\n")


def _write(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as target:
        target.write(data)
        target.flush()
        os.fsync(target.fileno())
    with _directory(path.parent) as directory:
        os.fsync(directory)


def _write_json(path: Path, value: object) -> None:
    _write(path, json.dumps(value, sort_keys=True).encode("ascii") + b"\n")


def seed() -> dict[str, int]:
    data = sys.stdin.buffer.read(4097)
    if len(data) > 4096:
        raise _DrillCheck("invalid_inputs")
    values = json.loads(data)
    if (
        not isinstance(values, dict)
        or values.keys() != _INPUT_NAMES
        or any(
            not isinstance(value, str) or not 0 < len(value) <= 160
            for value in values.values()
        )
    ):
        raise _DrillCheck("invalid_inputs")
    if (
        not re.fullmatch(r"[1-9][0-9]{0,15}", values["api-id"])
        or not re.fullmatch(r"[0-9a-fA-F]{32}", values["api-hash"])
        or not re.fullmatch(r"-[0-9]{13}", values["chat-id"])
        or not -1_997_852_516_352 <= int(values["chat-id"]) <= -1_000_000_000_001
    ):
        raise _DrillCheck("invalid_inputs")
    for name in ("api-id", "api-hash", "bot-token"):
        _write(_DATA / f"telegram-{name}", values[name].encode("ascii") + b"\n")
    for name in ("bot-token", "chat-id"):
        _write(_CONFIG / f"telegram-{name}", values[name].encode("ascii") + b"\n")
    TelegramAPISettings.from_environment(
        {
            "TELEGA_TELEGRAM_ENDPOINT": "http://telegram-bot-api-internal:8081",
            "TELEGA_TELEGRAM_CHAT_ID": values["chat-id"],
            "TELEGA_TELEGRAM_TOKEN_FILE": str(_CONFIG / "telegram-bot-token"),
        }
    )
    (_STAGING / "workspace").mkdir(mode=0o700)
    (_STAGING / "catalog").mkdir(mode=0o700)
    return {}


def _command(*args: str | Path) -> bytes:
    return subprocess.run(args, capture_output=True, check=True, timeout=30).stdout  # nosec B603


def _fixture(path: Path, size: int, entropy_seed: int) -> dict[str, int | str]:
    # This generator writes reproducible synthetic data. Official tools generate all keys.
    rng = random.Random(entropy_seed)  # nosec B311
    digest = hashlib.sha256()
    with path.open("xb") as output:
        for start in range(0, size, _BUFFER):
            chunk = rng.randbytes(min(size - start, _BUFFER))
            output.write(chunk)
            digest.update(chunk)
        output.flush()
        os.fsync(output.fileno())
        allocation = os.fstat(output.fileno()).st_blocks * 512
    if allocation < size:
        raise _DrillCheck("fixture_allocation")
    return {"bytes": size, "sha256": digest.hexdigest()}


def fixtures(case: str) -> dict[str, int]:
    large_size, _ = _CASES[case]
    with _directory(_DATA) as directory:
        check_space(directory, large_size + 4096)
    identity = SnapshotIdentity(
        RepositoryId(uuid4()), ServerId(uuid4()), SnapshotId(uuid4())
    )
    for role in ("snapshot", "catalog"):
        _command(
            "minisign",
            "-G",
            "-W",
            "-s",
            _DATA / f"{role}.key",
            "-p",
            _DATA / f"{role}.pub",
        )
    age_identity = _CONFIG / "recovery.key"
    _command("age-keygen", "-o", age_identity)
    recipient = _command("age-keygen", "-y", age_identity).decode("ascii").strip()
    _write(_DATA / "recipient", recipient.encode("ascii") + b"\n")
    expected = []
    for name, size, entropy_seed in (
        ("primary", large_size, 5001),
        ("secondary", 4096, 5002),
    ):
        component = _DATA / name
        component.mkdir(mode=0o700)
        expected.append(
            {
                "component_id": str(uuid4()),
                "name": name,
                "payload": _fixture(component / "payload.bin", size, entropy_seed),
            }
        )
    plan = {"case": case, "identity": identity.to_dict(), "components": expected}
    _write_json(_DATA / "fixture.json", plan)
    _write_json(_STAGING / "fixture.json", plan)
    trust = RecoveryConfiguration.from_public_keys(
        CatalogScope(identity.repository_id, identity.server_id),
        catalog_public_keys=(_DATA / "catalog.pub",),
        snapshot_public_keys=(_DATA / "snapshot.pub",),
    )
    _write(_STAGING / "public-trust.json", trust.to_json())
    return {"fixture_bytes": large_size + 4096}


def _provider(timeout: int) -> TelegramStorageProvider:
    settings = TelegramAPISettings.from_environment(
        {
            "TELEGA_TELEGRAM_ENDPOINT": "http://telegram-bot-api-internal:8081",
            "TELEGA_TELEGRAM_CHAT_ID": (_INPUTS / "telegram-chat-id")
            .read_text(encoding="ascii")
            .strip(),
            "TELEGA_TELEGRAM_TOKEN_FILE": str(_INPUTS / "telegram-bot-token"),
            "TELEGA_TELEGRAM_TIMEOUT": str(timeout),
        }
    )
    return TelegramStorageProvider(
        TelegramBotAPI(settings),
        cache_directory=_CACHE,
        staging_directory=_STAGING,
    )


def _plan(root: Path, case: str):
    plan = json.loads((root / "fixture.json").read_bytes())
    if plan["case"] != case or tuple(row["name"] for row in plan["components"]) != (
        "primary",
        "secondary",
    ):
        raise _DrillCheck("wrong_fixture")
    identity = SnapshotIdentity.from_dict(plan["identity"])
    return identity, plan["components"]


def upload(case: str, timeout: int = 900) -> dict[str, int]:
    provider = _provider(timeout)
    identity, expected = _plan(_DATA, case)
    # A pre-existing catalog pin belongs to a different trial/scope.
    try:
        provider._api.pinned_catalog()
    except ObjectNotFound:
        pass
    else:
        raise _DrillCheck("preexisting_catalog_pin")
    draft = SnapshotManifest(
        identity,
        BackupState.DRAFT,
        BackupTimestamps(datetime.now(UTC)),
        tuple(
            ComponentManifest(
                ComponentId(UUID(row["component_id"])),
                "application",
                SourceMetadata(str(_DATA / row["name"])),
                (),
            )
            for row in expected
        ),
    )
    with telegram_rolling_upload(provider, identity) as target:
        result = capture_rolling_snapshot(
            draft,
            _STAGING / "workspace",
            target,
            recipients=((_DATA / "recipient").read_text(encoding="ascii").strip(),),
            signing_key=_DATA / "snapshot.key",
            signing_public_key=_DATA / "snapshot.pub",
            secret_paths=(_DATA / "catalog.key", _INPUTS / "telegram-bot-token"),
            policy=RollingPolicy(part_size=_CASES[case][1]),
        )
    if result.transfer.phase is not RollingPhase.SEALED:
        raise _DrillCheck("unexpected_upload_state")
    sizes = [
        part.integrity.size_bytes
        for archive in result.index.archives
        for part in archive.parts
    ]
    exact_parts = sizes.count(DEFAULT_PART_SIZE)
    if case == "full-part" and exact_parts != 1:
        raise _DrillCheck("full_part_boundary")
    return {
        "ciphertext_bytes": sum(sizes),
        "parts": len(sizes),
        "maximum_part_bytes": max(sizes),
        "full_size_parts": exact_parts,
    }


def logout(timeout: int = 900) -> dict[str, int]:
    api = _provider(timeout)._api
    api.validate_destination(posting=False)
    # Use the existing private HTTP transport and its uncertain-mutation behavior.
    confirmed = api._request(
        "logOut", lambda: (b"{}",), "application/json", 2, None, upload=True
    )
    if confirmed is not True:
        raise _DrillCheck("logout_unconfirmed")
    return {}


def verify(case: str, pin: bool, timeout: int = 900) -> dict[str, int]:
    identity, _ = _plan(_DATA, case)
    trust = RecoveryConfiguration.load(_CONFIG / "public-trust.json")
    provider = _provider(timeout)
    catalog = TelegramCatalog(provider, trust)
    writer = TelegramCatalogWriter(catalog, _STAGING / "catalog")
    workspace = _STAGING / "workspace"
    storage = StorageManager()
    # The host runner starts this service only after logging out and stopping
    # the upload server. The provider also validates the new empty cache.
    with telegram_rolling_readback(
        provider,
        workspace,
        identity,
        fresh_server_confirmed=True,
        storage=storage,
    ) as reader:
        result = finish_rolling_snapshot(
            workspace,
            identity,
            reader,
            trusted_keys=(_DATA / "snapshot.pub",),
            storage=storage,
        )
        head, records = inspect_rolling_transfer(workspace, identity)
        parts = tuple(item for item in records if item.item.metadata is None)
        if (
            result.transfer != head
            or head.phase is not RollingPhase.PUBLISHED
            or not parts
            or any(not item.released for item in parts)
        ):
            raise _DrillCheck("unverified_or_retained_parts")
        publication = publish_rolling_telegram_catalog(
            workspace,
            reader,
            writer,
            signing_key=_DATA / "catalog.key",
            public_key=_DATA / "catalog.pub",
            initialize=True,
            pin=pin,
            storage=storage,
        )
    _write(
        _CONFIG / "bootstrap.json",
        replace(
            trust, checkpoint=publication.checkpoint, reference=publication.reference
        ).to_json(),
    )
    if pin and publication.pin is not CatalogPinState.PINNED:
        raise _DrillCheck("pin_unconfirmed")
    return {
        "verified_objects": len(records),
        "released_parts": len(parts),
        "catalog_generation": publication.checkpoint.generation,
    }


def _digest(file: IO[bytes]) -> str:
    digest = hashlib.sha256()
    while chunk := file.read(_BUFFER):
        digest.update(chunk)
    return digest.hexdigest()


def _verify_tar(path: Path, expected: dict[str, int | str]) -> None:
    found = False
    with tarfile.open(path, mode="r|") as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            if member.isdir() and name == PurePosixPath("."):
                continue
            if (
                found
                or not member.isreg()
                or name != PurePosixPath("payload.bin")
                or member.size != expected["bytes"]
            ):
                raise _DrillCheck("unexpected_recovery_member")
            stream = archive.extractfile(member)
            if stream is None:
                raise _DrillCheck("recovery_payload_missing")
            with stream:
                if _digest(stream) != expected["sha256"]:
                    raise _DrillCheck("recovery_payload_mismatch")
            found = True
    if not found:
        raise _DrillCheck("recovery_payload_missing")


def _check_restored(paths: tuple[Path, ...], components: list) -> None:
    by_component = {path.parent.name: path for path in paths}
    if len(paths) != len(components) or by_component.keys() != {
        row["component_id"] for row in components
    }:
        raise _DrillCheck("unexpected_recovery_components")
    for row in components:
        _verify_tar(by_component[row["component_id"]], row["payload"])


def recover(case: str, pin: bool, timeout: int = 900) -> dict[str, int]:
    # This service receives no original fixture bytes, signing key or transfer journal.
    if (_DATA / "fixture.json").exists() or (_STAGING / "workspace").exists():
        raise _DrillCheck("original_application_state_visible")
    identity, expected = _plan(_STAGING, case)
    trust = RecoveryConfiguration.load(_STAGING / "bootstrap.json")
    catalog = TelegramCatalog(_provider(timeout), trust)
    reference = trust.reference
    if reference is None or trust.checkpoint is None:
        raise _DrillCheck("bootstrap_incomplete")
    selected = (
        catalog.discover_pinned() if pin else catalog.discover_reference(reference)
    )
    if (
        selected.freshness is not CatalogFreshness.CHECKPOINT_VERIFIED
        or selected.reference != reference
        or selected.signed.checkpoint != trust.checkpoint
        or len(selected.signed.catalog.snapshots) != 1
        or selected.signed.catalog.snapshots[0].identity != identity
        or selected.signed.catalog.snapshots[0].verification
        is not CatalogVerification.INDEPENDENT
    ):
        raise _DrillCheck("catalog_identity_or_integrity")
    age_identity = _CONFIG / "recovery.key"
    secondary = expected[-1:]
    subset = catalog.recover_snapshot(
        identity,
        _DATA / "selective",
        identity_file=age_identity,
        source=reference,
        component_ids=(ComponentId(UUID(secondary[0]["component_id"])),),
    )
    _check_restored(subset.paths, secondary)
    whole = catalog.recover_snapshot(
        identity,
        _DATA / "full",
        identity_file=age_identity,
        source=reference,
    )
    _check_restored(whole.paths, expected)
    return {
        "full_components": len(whole.paths),
        "selective_components": len(subset.paths),
    }


def _allocated(path: Path) -> int:
    # Dedicated mounts only. Count allocated blocks and never follow cached links.
    initial = path.lstat()
    if not stat.S_ISDIR(initial.st_mode):
        raise _DrillCheck("measurement_mount_missing")
    count = initial.st_blocks * 512
    pending = [path]
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    try:
                        item = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    count += item.st_blocks * 512
                    if stat.S_ISDIR(item.st_mode) and item.st_dev == initial.st_dev:
                        pending.append(Path(entry.path))
        except FileNotFoundError:
            continue
    return count


def monitor() -> dict[str, int]:
    stopped = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_args: stopped.set())
    peak = {name: 0 for name in _SAMPLES}
    samples = 0
    published = _DATA / "samples.json"
    pending = _DATA / "samples-next.json"
    while not stopped.is_set():
        for name in _SAMPLES:
            peak[name] = max(peak[name], _allocated(_MEASURE / name.replace("_", "-")))
        samples += 1
        _write_json(
            pending, {"sample_count": samples, "interval_ms": _INTERVAL_MS, **peak}
        )
        os.replace(pending, published)
        stopped.wait(_INTERVAL_MS / 1000)
    return {}


def _failure(error: Exception) -> str:
    if isinstance(error, _DrillCheck):
        return error.code
    for kind, label in (
        (TransferUncertain, "uncertain_transfer"),
        (TelegramDestinationError, "destination_rejected"),
        (TelegramRejected, "telegram_request_rejected"),
        (TelegramUnavailable, "telegram_unavailable"),
        (ResourceLimitExceeded, "resource_limit"),
        (ObjectNotFound, "object_missing"),
        (IntegrityError, "integrity_failure"),
        (subprocess.SubprocessError, "tool_failed"),
        (ArchiveError, "archive_failed"),
        (OSError, "filesystem_failed"),
        (ValueError, "invalid_metadata"),
    ):
        if isinstance(error, kind):
            return label
    return "internal_error"


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__)
    parser.add_argument(
        "stage",
        choices=(
            "seed",
            "fixtures",
            "upload",
            "logout",
            "verify",
            "recover",
            "monitor",
            "samples",
        ),
    )
    parser.add_argument("--case", choices=tuple(_CASES), default="small")
    parser.add_argument("--api-timeout", type=int, default=900)
    parser.add_argument("--pin", action="store_true")
    parser.add_argument("--authorize-live", action="store_true")
    options = parser.parse_args(argv)
    if options.stage in _LIVE_STAGES and not options.authorize_live:
        print('{"status":"failed","reason":"authorization_required"}')
        return 2
    if not 1 <= options.api_timeout <= 3600:
        parser.error("")
    os.umask(0o077)
    actions: dict[str, Callable[[], dict[str, int]]] = {
        "seed": seed,
        "fixtures": lambda: fixtures(options.case),
        "upload": lambda: upload(options.case, options.api_timeout),
        "logout": lambda: logout(options.api_timeout),
        "verify": lambda: verify(options.case, options.pin, options.api_timeout),
        "recover": lambda: recover(options.case, options.pin, options.api_timeout),
        "monitor": monitor,
        "samples": lambda: json.loads((_DATA / "samples.json").read_bytes()),
    }
    try:
        result = actions[options.stage]()
        print(json.dumps({"status": "passed", "metrics": result}, sort_keys=True))
        return 0
    except Exception as error:
        if isinstance(error, UploadRejected) and isinstance(
            error.__cause__, TelegramRejected
        ):
            error = error.__cause__
        payload: dict[str, object] = {"status": "failed", "reason": _failure(error)}
        if isinstance(error, TelegramRejected) and error.details is not None:
            payload["telegram"] = error.details
        print(json.dumps(payload, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
