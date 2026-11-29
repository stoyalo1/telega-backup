"""Exercise signed Telegram catalogs and recovery with disposable keys and a mocked API."""

import hashlib
import json
import random
import shutil
import struct
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4, uuid5

import pytest
from test_telegram_storage import (
    Connection,
    Document,
    Reply,
    Server,
    Trial,
    _publish,
    _run,
    _storage,
)
from test_telegram_storage import trial as trial

from telega_backup import telegram_api
from telega_backup.archive_selection import ArchiveSelection
from telega_backup.catalog import (
    MAX_CATALOG_OBJECTS,
    MAX_CATALOG_PACKAGE_BYTES,
    CatalogConflict,
    CatalogFreshness,
    CatalogRollback,
    CatalogScope,
    CatalogVerification,
    OpaqueLocation,
    SignedCatalog,
    TelegramLocation,
    sign_catalog,
    verify_catalog,
)
from telega_backup.catalog_journal import (
    CatalogPublicationUncertain,
    CatalogWriterBusy,
    _Journal,
)
from telega_backup.catalog_recovery import MAX_BOOTSTRAP_BYTES, RecoveryConfiguration
from telega_backup.manifests import (
    BackupState,
    BackupTimestamps,
    ComponentId,
    ComponentManifest,
    RepositoryId,
    SnapshotId,
    SnapshotManifest,
    SourceMetadata,
)
from telega_backup.recovery import browse_archive, plan_recovery, restore_snapshot
from telega_backup.signatures import _sign_bytes
from telega_backup.snapshot_capture import capture_snapshot
from telega_backup.snapshot_transfer import upload_snapshot
from telega_backup.storage_provider import (
    AlreadyExists,
    IntegrityError,
    ObjectNotFound,
    ResourceLimitExceeded,
    UnsafeStoragePath,
)
from telega_backup.telegram_api import (
    TelegramDestinationError,
    TelegramProtocolError,
    TelegramRejected,
    TelegramUploadUncertain,
)
from telega_backup.telegram_catalog import (
    CatalogPinState,
    TelegramCatalog,
    TelegramCatalogWriter,
)


def _config(trial: Trial) -> RecoveryConfiguration:
    return RecoveryConfiguration.from_public_keys(
        CatalogScope(trial.identity.repository_id, trial.identity.server_id),
        catalog_public_keys=(trial.public,),
        snapshot_public_keys=(trial.public,),
    )


def _keys(trial: Trial) -> dict[str, Path]:
    return {"signing_key": trial.signing, "public_key": trial.public}


def _setup(trial: Trial, tmp_path: Path):
    provider = trial.provider()
    _publish(trial, provider)
    catalog = TelegramCatalog(provider, _config(trial))
    journal = tmp_path / "journal"
    journal.mkdir(mode=0o700)
    return catalog, TelegramCatalogWriter(catalog, journal, storage=_storage()), journal


def _pin(trial: Trial, publication) -> Document:
    location = publication.reference.location
    assert isinstance(location, TelegramLocation)
    document = trial.server.remote[location.file_id]
    trial.server.pinned = document
    return document


def test_secure_extraction_uses_authenticated_catalog_reader(
    trial, tmp_path, monkeypatch
):
    catalog, writer, _ = _setup(trial, tmp_path)
    head = writer.publish_snapshot(trial.identity, initialize=True, **_keys(trial))
    cold = Server(tmp_path / "cold-extraction", trial.server.remote)
    cold.pinned = _pin(trial, head)
    cold.posting = False
    cold.member_status = "member"
    monkeypatch.setattr(
        telegram_api, "HTTPConnection", lambda *_args, **_kw: Connection(cold)
    )
    config = replace(catalog.config, checkpoint=head.checkpoint)
    recovery_catalog = TelegramCatalog(trial.provider(alternate=cold), config)
    output = tmp_path / "tree"
    with recovery_catalog.open_snapshot(trial.identity) as (reader, selected):
        assert selected.freshness is CatalogFreshness.CHECKPOINT_VERIFIED
        params = dict(
            expected_identity=trial.identity,
            trusted_keys=config.snapshot_keys,
            identity_file=trial.recovery,
            storage=_storage(),
        )
        object_fetches = list(cold.requested_files)
        plan = plan_recovery(reader, output, **params)
        assert not plan.issues and not output.exists()
        assert object_fetches == cold.requested_files
        result = restore_snapshot(reader, output, **params)
        archive_id = reader.index.archives[0].archive_id
        contents = browse_archive(
            reader,
            archive_id,
            expected_identity=trial.identity,
            trusted_keys=config.snapshot_keys,
            identity_file=trial.recovery,
        )
        assert [row.path for row in contents.search("RÉSUMÉ")] == ["résumé.txt"]
        selections = (ArchiveSelection(contents, ("nested/subdirectory/example.txt",)),)
        subset = restore_snapshot(
            reader, tmp_path / "subset", selections=selections, **params
        )
        assert subset.ciphertext_bytes_processed == contents.ciphertext_bytes_processed
        assert not (subset.paths[0] / "object.bin").exists()
        assert (
            subset.paths[0] / "nested/subdirectory/example.txt"
        ).read_text() == "Synthetic source text.\n"
    assert (result.paths[0] / "binary.bin").read_bytes() == b"\x00\xff\x10\x80"


def _capture_second(trial: Trial, tmp_path: Path):
    recipient = _run("age-keygen", "-y", trial.recovery).decode().strip()
    sources = []
    components = []
    for value in (b"synthetic sqlite dump", b"synthetic configuration"):
        directory = tmp_path / f"input-{uuid4()}"
        directory.mkdir()
        sample = directory / "sample"
        sample.write_bytes(value)
        sample.chmod(0o640)
        (directory / "sample-link").symlink_to("sample")
        components.append(
            ComponentManifest(
                ComponentId(uuid4()), "application", SourceMetadata(str(directory)), ()
            )
        )
        sources.append((directory, value))
    identity = replace(trial.identity, snapshot_id=SnapshotId(uuid4()))
    target = tmp_path / "second"
    index = capture_snapshot(
        SnapshotManifest(
            identity,
            BackupState.DRAFT,
            BackupTimestamps(datetime.now(UTC)),
            tuple(components),
        ),
        target,
        recipients=(recipient,),
        signing_key=trial.signing,
        signing_public_key=trial.public,
        part_size=256,
        storage=_storage(),
    )
    return (
        index,
        target,
        sources,
        tuple(component.component_id for component in components),
    )


def test_generations_and_state_free_full_and_selective_recovery(
    trial: Trial, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    catalog, writer, journal = _setup(trial, tmp_path)
    first = writer.publish_snapshot(trial.identity, initialize=True, **_keys(trial))
    assert first.pin is CatalogPinState.MANUAL
    assert not trial.server.calls["pinChatMessage"]
    first_document = _pin(trial, first)
    initial = catalog.discover_pinned()
    assert initial.freshness is CatalogFreshness.UNVERIFIED
    assert (
        initial.signed.catalog.snapshots[0].verification is CatalogVerification.CACHED
    )

    index, source, inputs, components = _capture_second(trial, tmp_path)
    assert (
        upload_snapshot(catalog._provider, source, trusted_keys=(trial.public,))
        == index
    )
    upload_server = trial.server
    cold = Server(tmp_path / "cold-verification", upload_server.remote)
    monkeypatch.setattr(
        telegram_api, "HTTPConnection", lambda *_args, **_kw: Connection(cold)
    )
    receipt = catalog._provider.snapshot_receipt(index.identity)
    independent = trial.provider(
        alternate=cold, receipts=(receipt,)
    ).verify_from_cold_server(
        index.identity, trusted_keys=(trial.public,), fresh_server_confirmed=True
    )
    monkeypatch.setattr(
        telegram_api, "HTTPConnection", lambda *_args, **_kw: Connection(upload_server)
    )
    upload_server.pin_rights = True
    second = writer.publish_snapshot(
        index.identity, pin=True, remote_verification=independent, **_keys(trial)
    )
    assert second.pin is CatalogPinState.PINNED
    assert upload_server.calls["pinChatMessage"] == 1
    assert upload_server.remote[first_document.fields["file_id"]] == first_document

    # Preserve only the independently stored trust record, age identity and mocked remote.
    kit = tmp_path / "public-bootstrap.json"
    kit.write_bytes(replace(catalog.config, checkpoint=first.checkpoint).to_json())
    for directory in (
        journal,
        trial.source,
        source,
        trial.staging,
        cold.cache,
        upload_server.cache,
    ):
        shutil.rmtree(directory)
    for directory, _ in inputs:
        shutil.rmtree(directory)
    trial.signing.unlink()
    trial.public.unlink()

    reader_server = Server(tmp_path / "recovery-cache", upload_server.remote)
    reader_server.posting = False
    reader_server.member_status = "member"
    reader_server.pinned = upload_server.pinned
    monkeypatch.setattr(
        telegram_api, "HTTPConnection", lambda *_args, **_kw: Connection(reader_server)
    )
    reader = TelegramCatalog(
        trial.provider(alternate=reader_server), RecoveryConfiguration.load(kit)
    )
    with pytest.raises(ObjectNotFound):
        reader._provider.snapshot_receipt(index.identity)
    discovered = reader.discover_pinned()
    assert discovered.freshness is CatalogFreshness.CHECKPOINT_VERIFIED
    assert discovered.signed.checkpoint == second.checkpoint
    assert discovered.signed.catalog.snapshots[0] == initial.signed.catalog.snapshots[0]
    assert (
        discovered.signed.catalog.snapshots[1].verification
        is CatalogVerification.INDEPENDENT
    )
    assert reader_server.pinned is not None
    assert set(reader_server.requested_files) == {
        reader_server.pinned.fields["file_id"],
        first_document.fields["file_id"],
    }
    assert reader_server.calls["sendDocument"] == 0

    restored = reader.recover_snapshot(
        index.identity,
        tmp_path / "full",
        identity_file=trial.recovery,
        storage=_storage(),
    )
    assert restored.freshness is CatalogFreshness.CHECKPOINT_VERIFIED
    assert len(restored.paths) == len(components)
    for component, (_, expected) in zip(components, inputs, strict=True):
        archive = next(
            path for path in restored.paths if path.parent.name == str(component)
        )
        output = tmp_path / f"extract-{component}"
        output.mkdir()
        _run(
            "tar",
            "--extract",
            "--same-permissions",
            "--file",
            archive,
            "--directory",
            output,
        )
        assert (output / "sample").read_bytes() == expected
        assert (output / "sample").stat().st_mode & 0o777 == 0o640
        assert (output / "sample-link").readlink() == Path("sample")

    reader_server.requested_files.clear()
    reader_server.pinned = None
    exact = TelegramCatalog(
        reader._provider, replace(reader.config, reference=second.reference)
    )
    selected = exact.recover_snapshot(
        index.identity,
        tmp_path / "selective",
        identity_file=trial.recovery,
        component_ids=(components[0],),
        storage=_storage(),
    )
    assert len(selected.paths) == 1
    assert _run("tar", "-xOf", selected.paths[0], "./sample") == inputs[0][1]
    unselected = {
        part.part_id
        for archive in index.archives
        if archive.component_id == components[1]
        for part in archive.parts
    }
    record = discovered.signed.catalog.snapshots[1]
    assert unselected
    assert not any(
        isinstance(item.location, TelegramLocation)
        and item.location.file_id in reader_server.requested_files
        for item in record.objects
        if item.spec.object_id in unselected
    )
    with pytest.raises(AlreadyExists):
        exact.recover_snapshot(
            index.identity,
            tmp_path / "full",
            identity_file=trial.recovery,
            storage=_storage(),
        )
    with pytest.raises(ObjectNotFound, match="expected snapshot"):
        exact.recover_snapshot(
            replace(index.identity, snapshot_id=SnapshotId(uuid4())),
            tmp_path / "wrong",
            identity_file=trial.recovery,
            storage=_storage(),
        )

    package = tmp_path / "saved.catalog"
    package.write_bytes(first_document.content)
    request_count = sum(reader_server.calls.values())
    assert (
        reader.import_catalog(package).freshness is CatalogFreshness.CHECKPOINT_VERIFIED
    )
    assert sum(reader_server.calls.values()) == request_count
    older = reader.recover_snapshot(
        trial.identity,
        tmp_path / "offline-import",
        source=package,
        identity_file=trial.recovery,
        storage=_storage(),
    )
    binary = _run("tar", "-xOf", older.paths[0], "./object.bin")
    assert binary == random.Random(415).randbytes(30 * 1024)


def test_invalid_signatures_scope_references_and_bounded_metadata(
    trial: Trial, tmp_path: Path
) -> None:
    catalog, writer, _ = _setup(trial, tmp_path)
    result = writer.publish_snapshot(trial.identity, initialize=True, **_keys(trial))
    document = _pin(trial, result)
    signed = catalog.discover_pinned().signed
    raw = document.content
    for package in (raw[:-1], raw + b"x", raw[:-12] + b"?" * 12):
        with pytest.raises(IntegrityError):
            catalog.import_catalog(package)
    with pytest.raises(IntegrityError, match="oversized"):
        catalog.import_catalog(bytes(MAX_CATALOG_PACKAGE_BYTES + 1))
    with pytest.raises(ResourceLimitExceeded):
        RecoveryConfiguration.from_json(bytes(MAX_BOOTSTRAP_BYTES + 1))
    other_signing, other_public = (
        tmp_path / "second-signing",
        tmp_path / "second-public",
    )
    _run("minisign", "-G", "-W", "-s", other_signing, "-p", other_public)
    with pytest.raises(IntegrityError, match="signature"):
        verify_catalog(raw, (other_public,))
    wrong_snapshot_trust = RecoveryConfiguration.from_public_keys(
        catalog.config.scope,
        catalog_public_keys=(trial.public,),
        snapshot_public_keys=(other_public,),
    )
    recovery = TelegramCatalog(catalog._provider, wrong_snapshot_trust)
    with pytest.raises(IntegrityError, match="signature"):
        recovery.recover_snapshot(
            trial.identity, tmp_path / "untrusted", identity_file=trial.recovery
        )
    assert not (tmp_path / "untrusted").exists()
    wrong_scope = replace(catalog.config.scope, repository_id=RepositoryId(uuid4()))
    other_scope = TelegramCatalog(
        catalog._provider, replace(catalog.config, scope=wrong_scope)
    )
    with pytest.raises(CatalogConflict):
        other_scope.import_catalog(raw)

    entry = signed.catalog.snapshots[0]
    first = entry.objects[0]
    assert isinstance(first.location, TelegramLocation)
    requests = len(trial.server.requested_files)
    for field in ("chat_id", "bot_id"):
        identifier = getattr(first.location, field)
        substitute = replace(
            first, location=replace(first.location, **{field: identifier + 1})
        )
        record = replace(entry, objects=(substitute, *entry.objects[1:]))
        package = sign_catalog(
            replace(signed.catalog, snapshots=(record,)), trial.signing, trial.public
        ).package()
        with pytest.raises(TelegramDestinationError):
            catalog.import_catalog(package)
        with pytest.raises(TelegramDestinationError):
            assert isinstance(result.reference.location, TelegramLocation)
            catalog.discover_reference(
                replace(
                    result.reference,
                    location=replace(
                        result.reference.location, **{field: identifier + 1}
                    ),
                )
            )
    assert len(trial.server.requested_files) == requests

    opaque = replace(first, location=OpaqueLocation("local", "object_handle"))
    abstract = replace(entry, objects=(opaque, *entry.objects[1:]), upload_origin=None)
    modeled = replace(signed.catalog, snapshots=(abstract,))
    verified = sign_catalog(modeled, trial.signing, trial.public)
    assert verify_catalog(verified.package(), (trial.public,)).catalog == modeled

    for invalid in (
        {"format_version": 2},
        {"generation": True},
        {"source_path": "fixture-private-name"},
        {"identity": {**entry.identity.to_dict(), "label": "fixture-name"}},
        {"upload_state": "ambiguous"},
        {"objects": [None] * (MAX_CATALOG_OBJECTS + 1)},
    ):
        fields = signed.catalog.to_dict()
        if invalid.keys() <= {"format_version", "generation"}:
            fields.update(invalid)
        else:
            fields["snapshots"][0].update(invalid)
        message = json.dumps(fields).encode()
        signature = _sign_bytes(message, trial.signing, "Synthetic catalog test", None)
        with pytest.raises(IntegrityError):
            catalog.import_catalog(
                SignedCatalog(signed.catalog, message, signature).package()
            )


def test_checkpoint_rollback_fork_and_package_substitution(
    trial: Trial, tmp_path: Path
) -> None:
    catalog, writer, _ = _setup(trial, tmp_path)
    first = writer.publish_snapshot(trial.identity, initialize=True, **_keys(trial))
    old = _pin(trial, first)
    index, source, _, _ = _capture_second(trial, tmp_path)
    upload_snapshot(catalog._provider, source, trusted_keys=(trial.public,))
    second = writer.publish_snapshot(index.identity, **_keys(trial))
    current = _pin(trial, second)
    stable = TelegramCatalog(
        catalog._provider, replace(catalog.config, checkpoint=second.checkpoint)
    )
    head = stable.discover_pinned().signed
    trial.server.pinned = old
    with pytest.raises(CatalogRollback):
        stable.discover_pinned()

    fork = sign_catalog(
        replace(
            head.catalog, created_at=head.catalog.created_at + timedelta(seconds=1)
        ),
        trial.signing,
        trial.public,
    ).package()
    with pytest.raises(CatalogConflict, match="trusted checkpoint"):
        stable.import_catalog(fork)
    anchoring = TelegramCatalog(
        catalog._provider, replace(catalog.config, checkpoint=first.checkpoint)
    )
    with pytest.raises(CatalogConflict, match="predecessor"):
        anchoring.import_catalog(current.content)
    assert (
        anchoring.import_catalog(
            current.content, fetch_predecessor=lambda _ref: old.content
        ).freshness
        is CatalogFreshness.CHECKPOINT_VERIFIED
    )
    with pytest.raises(IntegrityError, match="signed reference"):
        anchoring.import_catalog(current.content, fetch_predecessor=lambda _ref: fork)
    trial.server.pinned = current
    newer = replace(head.catalog, previous_digest="0" * 64)
    inconsistent = sign_catalog(newer, trial.signing, trial.public)
    with pytest.raises(CatalogConflict, match="append"):
        anchoring.import_catalog(
            inconsistent.package(), fetch_predecessor=lambda _ref: old.content
        )
    location = second.reference.location
    assert isinstance(location, TelegramLocation)
    with pytest.raises(IntegrityError, match="digest"):
        catalog.discover_reference(
            replace(
                second.reference,
                location=replace(
                    location,
                    file_id=old.fields["file_id"],
                    file_unique_id=old.fields["file_unique_id"],
                ),
                spec=replace(
                    second.reference.spec,
                    integrity=replace(
                        second.reference.spec.integrity, size_bytes=len(old.content)
                    ),
                ),
            )
        )


def test_manual_catalog_and_archive_recovery_with_linux_utilities(
    trial: Trial, tmp_path: Path
) -> None:
    _, writer, _ = _setup(trial, tmp_path)
    published = writer.publish_snapshot(trial.identity, initialize=True, **_keys(trial))
    package = _pin(trial, published).content
    documents = {doc.name: doc.content for doc in trial.server.remote.values()}
    calls = trial.server.calls.copy()
    shutil.rmtree(trial.source)
    shutil.rmtree(trial.server.cache)
    trial.signing.unlink()

    prefix = b"TELEGA-CATALOG-1\n"
    assert package.startswith(prefix)
    lengths = struct.Struct(">II")
    json_size, signature_size = lengths.unpack_from(package, len(prefix))
    start = len(prefix) + lengths.size
    assert start + json_size + signature_size == len(package)
    message, signature = tmp_path / "catalog.json", tmp_path / "catalog.minisig"
    message.write_bytes(package[start : start + json_size])
    signature.write_bytes(package[start + json_size :])
    _run("minisign", "-Vm", message, "-x", signature, "-p", trial.public)
    assert (
        hashlib.sha256(message.read_bytes()).hexdigest() == published.checkpoint.digest
    )

    snapshot = json.loads(message.read_bytes())["snapshots"][0]
    assert snapshot["identity"] == trial.identity.to_dict()
    snapshot_id = UUID(snapshot["identity"]["snapshot_id"])
    objects = {}
    for record in snapshot["objects"]:
        object_id = record["object_id"]
        data = documents[f"{object_id}.bin"]
        assert len(data) == record["size_bytes"]
        assert _run("sha256sum", data=data).split()[0].decode() == record["sha256"]
        objects[object_id] = data
    index = tmp_path / "transport.json"
    index_signature = tmp_path / "transport.json.minisig"
    index.write_bytes(objects[snapshot["transport_index_object_id"]])
    index_signature.write_bytes(
        objects[str(uuid5(snapshot_id, "telega-backup/v1/transport-signature"))]
    )
    _run("minisign", "-Vm", index, "-x", index_signature, "-p", trial.public)
    transport = json.loads(index.read_bytes())
    assert {key: transport[key] for key in snapshot["identity"]} == snapshot["identity"]
    encrypted = objects[str(uuid5(snapshot_id, "telega-backup/v1/encrypted-manifest"))]
    assert (
        hashlib.sha256(encrypted).hexdigest()
        == transport["encrypted_manifest"]["sha256"]
    )
    manifest = json.loads(_run("age", "-d", "-i", trial.recovery, data=encrypted))
    assert {key: manifest[key] for key in snapshot["identity"]} == snapshot["identity"]
    archive = transport["archives"][0]
    ciphertext = b"".join(objects[part["part_id"]] for part in archive["parts"])
    assert hashlib.sha256(ciphertext).hexdigest() == archive["ciphertext"]["sha256"]
    compressed = _run("age", "-d", "-i", trial.recovery, data=ciphertext)
    tar = _run("zstd", "-dc", data=compressed)
    assert (
        hashlib.sha256(tar).hexdigest()
        == manifest["components"][0]["archives"][0]["payload"]["sha256"]
    )
    assert _run("tar", "-xOf", "-", "./object.bin", data=tar) == random.Random(
        415
    ).randbytes(30 * 1024)
    assert trial.server.calls == calls


def test_pinned_discovery_bounds_and_posting_permissions(
    trial: Trial, tmp_path: Path
) -> None:
    catalog, writer, _ = _setup(trial, tmp_path)
    downloads = trial.server.calls["getFile"]
    uploads = trial.server.calls["sendDocument"]
    with pytest.raises(ObjectNotFound, match="no pinned"):
        catalog.discover_pinned()
    trial.server.pinned = next(iter(trial.server.remote.values()))
    with pytest.raises(ObjectNotFound, match="not a catalog"):
        catalog.discover_pinned()
    trial.server.pinned = Document(1000, "arbitrary.catalog", b"fixture")
    with pytest.raises(TelegramProtocolError, match="filename"):
        catalog.discover_pinned()
    trial.server.pinned = Document(
        1000, f"{uuid4()}.catalog", bytes(MAX_CATALOG_PACKAGE_BYTES + 1)
    )
    with pytest.raises(ResourceLimitExceeded, match="size"):
        catalog.discover_pinned()
    assert trial.server.calls["getFile"] == downloads
    trial.server.pinned = None
    with pytest.raises(TelegramDestinationError, match="permission"):
        writer.publish_snapshot(
            trial.identity, initialize=True, pin=True, **_keys(trial)
        )
    assert trial.server.calls["sendDocument"] == uploads

    result = writer.publish_snapshot(trial.identity, initialize=True, **_keys(trial))
    _pin(trial, result)
    alternate = tmp_path / "other-journal"
    alternate.mkdir(mode=0o700)
    another = TelegramCatalogWriter(catalog, alternate, storage=_storage())
    with pytest.raises(CatalogConflict, match="checkpoint"):
        another.publish_snapshot(trial.identity, **_keys(trial))
    with pytest.raises(CatalogConflict, match="already exists"):
        writer.publish_snapshot(trial.identity, **_keys(trial))


@pytest.mark.parametrize("uncertain", [True, False])
def test_incomplete_upload_never_enters_catalog(
    trial: Trial, tmp_path: Path, uncertain: bool
) -> None:
    server = trial.server
    failure = (
        TimeoutError("synthetic lost object acknowledgement")
        if uncertain
        else Reply(403, {"ok": False, "error_code": 403})
    )

    def acknowledge_first(document):
        server.inject["sendDocument"].append(failure)
        return Reply(
            200,
            {
                "ok": True,
                "result": {
                    "message_id": document.number,
                    "chat": server.chat,
                    "document": document.fields,
                },
            },
        )

    server.after_upload = acknowledge_first
    provider = trial.provider()
    with pytest.raises(TelegramUploadUncertain if uncertain else TelegramRejected):
        _publish(trial, provider)
    assert len(provider.acknowledged_objects(trial.identity)) == 1
    journal = tmp_path / "journal"
    journal.mkdir(mode=0o700)
    writer = TelegramCatalogWriter(
        TelegramCatalog(provider, _config(trial)), journal, storage=_storage()
    )
    before = server.calls["sendDocument"]
    with pytest.raises(ObjectNotFound):
        writer.publish_snapshot(trial.identity, initialize=True, **_keys(trial))
    assert server.calls["sendDocument"] == before
    assert not list(journal.iterdir())


def test_catalog_journal_never_stages_inside_cache(
    trial: Trial, tmp_path: Path
) -> None:
    catalog, _, journal = _setup(trial, tmp_path)
    writer = TelegramCatalogWriter(
        catalog, journal, storage=_storage(staging_directory=trial.server.cache)
    )
    before = trial.server.calls["sendDocument"]
    with pytest.raises(UnsafeStoragePath):
        writer.publish_snapshot(trial.identity, initialize=True, **_keys(trial))
    assert trial.server.calls["sendDocument"] == before
    assert not (trial.server.cache / ".telega-staging").exists()


def test_uncertain_catalog_acknowledgement_is_reconciled_without_resend(
    trial: Trial, tmp_path: Path
) -> None:
    catalog, writer, journal = _setup(trial, tmp_path)
    calls = trial.server.calls
    with _Journal.acquire(journal, catalog.config.scope, _storage()):
        with pytest.raises(CatalogWriterBusy):
            writer.publish_snapshot(trial.identity, initialize=True, **_keys(trial))

    trial.server.inject["sendDocument"].append(
        Reply(403, {"ok": False, "error_code": 403})
    )
    with pytest.raises(TelegramRejected):
        writer.publish_snapshot(trial.identity, initialize=True, **_keys(trial))
    assert not (journal / "catalog-pending.json").exists()

    trial.server.after_upload = lambda _doc: TimeoutError(
        "synthetic catalog response lost"
    )
    with pytest.raises(CatalogPublicationUncertain) as error:
        writer.publish_snapshot(trial.identity, initialize=True, **_keys(trial))
    assert error.value.reference is None
    assert (journal / "catalog-pending.json").is_file()
    count = calls["sendDocument"]
    restarted = TelegramCatalogWriter(catalog, journal, storage=_storage())
    with pytest.raises(CatalogPublicationUncertain):
        restarted.publish_snapshot(trial.identity, initialize=True, **_keys(trial))
    assert calls["sendDocument"] == count

    trial.server.pinned = next(
        doc for doc in trial.server.remote.values() if doc.name.endswith(".catalog")
    )
    recovered = restarted.reconcile()
    assert recovered.checkpoint.generation == 1
    assert (journal / "catalog-0000000001.json").is_file()
    assert not (journal / "catalog-pending.json").exists()
    assert calls["sendDocument"] == count


def test_pin_response_loss_preserves_acknowledged_catalog(
    trial: Trial, tmp_path: Path
) -> None:
    catalog, writer, journal = _setup(trial, tmp_path)
    trial.server.pin_rights = True
    trial.server.inject["pinChatMessage"].append(
        TimeoutError("synthetic pin acknowledgement lost")
    )
    result = writer.publish_snapshot(
        trial.identity, initialize=True, pin=True, **_keys(trial)
    )
    assert result.pin is CatalogPinState.UNCERTAIN
    assert (journal / "catalog-0000000001.json").is_file()
    assert not (journal / "catalog-pending.json").exists()
    assert (
        catalog.discover_reference(result.reference).signed.checkpoint
        == result.checkpoint
    )
    assert trial.server.calls["pinChatMessage"] == 1


def test_acknowledgement_survives_interrupted_journal_cleanup(
    trial: Trial, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    catalog, writer, journal = _setup(trial, tmp_path)
    with monkeypatch.context() as patch:

        def failed_cleanup(*_args):
            raise OSError("synthetic interruption after acknowledgement")

        patch.setattr(_Journal, "clear", failed_cleanup)
        with pytest.raises(CatalogPublicationUncertain) as error:
            writer.publish_snapshot(trial.identity, initialize=True, **_keys(trial))
    reference = error.value.reference
    assert reference is not None
    assert (journal / "catalog-pending.json").is_file()
    assert (journal / "catalog-0000000001.json").is_file()
    downloads = trial.server.calls["sendDocument"]
    assert catalog.discover_reference(reference).signed.catalog.generation == 1
    with pytest.raises(CatalogConflict, match="already exists"):
        writer.publish_snapshot(trial.identity, **_keys(trial))
    assert not (journal / "catalog-pending.json").exists()
    assert trial.server.calls["sendDocument"] == downloads
