"""Wire format, state, reference and privacy tests for hybrid snapshots."""

import json
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from telega_backup.manifests import (
    ArchiveId,
    ArchiveIntegrity,
    ArchiveMetadata,
    BackupState,
    BackupTimestamps,
    ComponentDependency,
    ComponentId,
    ComponentManifest,
    ConsistencyGroup,
    ConsistencyGroupId,
    ContentManifest,
    ManifestError,
    PartId,
    RepositoryId,
    ServerId,
    SnapshotId,
    SnapshotIdentity,
    SnapshotManifest,
    SourceMetadata,
    TransportArchive,
    TransportIndex,
    TransportPart,
    UnsupportedManifestVersion,
)


@pytest.fixture
def snapshot() -> SnapshotManifest:
    start = datetime(2025, 1, 2, 3, 4, 5, 6789, tzinfo=UTC)
    data = ComponentManifest(
        ComponentId(uuid4()),
        "application",
        SourceMetadata("/synthetic/data", "Synthetic application"),
        (
            ArchiveMetadata(
                ArchiveId(uuid4()), start, ArchiveIntegrity(10240, "a" * 64)
            ),
        ),
    )
    configuration = ComponentManifest(
        ComponentId(uuid4()),
        "system",
        SourceMetadata("/synthetic/config"),
        (
            ArchiveMetadata(
                ArchiveId(uuid4()), start, ArchiveIntegrity(10240, "b" * 64)
            ),
            ArchiveMetadata(
                ArchiveId(uuid4()), start, ArchiveIntegrity(20480, "c" * 64)
            ),
        ),
    )
    return SnapshotManifest(
        SnapshotIdentity(RepositoryId(uuid4()), ServerId(uuid4()), SnapshotId(uuid4())),
        BackupState.COMPLETED,
        BackupTimestamps(start, start + timedelta(minutes=1)),
        (data, configuration),
        (
            ConsistencyGroup(
                ConsistencyGroupId(uuid4()),
                (data.component_id, configuration.component_id),
            ),
        ),
        (ComponentDependency(data.component_id, configuration.component_id),),
    )


@pytest.fixture
def transport(snapshot: SnapshotManifest) -> TransportIndex:
    archives = []
    for component in snapshot.components:
        for archive in component.archives:
            archives.append(
                TransportArchive(
                    component.component_id,
                    archive.archive_id,
                    ArchiveIntegrity(480, "d" * 64),
                    (
                        TransportPart(
                            PartId(uuid4()), 1, ArchiveIntegrity(300, "e" * 64)
                        ),
                        TransportPart(
                            PartId(uuid4()), 2, ArchiveIntegrity(180, "f" * 64)
                        ),
                    ),
                )
            )
    return TransportIndex(snapshot.identity, tuple(archives))


def test_snapshot_and_independent_archives_round_trip(
    snapshot: SnapshotManifest, transport: TransportIndex
) -> None:
    assert SnapshotManifest.from_json(snapshot.to_json()) == snapshot
    assert (
        json.loads(snapshot.to_json())["timestamps"]["created_at"]
        == "2025-01-02T03:04:05.006789Z"
    )
    decoded_index = TransportIndex.from_json(transport.to_json())
    assert decoded_index == transport
    decoded_index.validate_against(snapshot)

    for component in snapshot.components:
        for archive in component.archives:
            content = snapshot.content_for(archive.archive_id)
            assert ContentManifest.from_json(content.to_json()) == content
            assert content.identity == snapshot.identity
            assert content.component_id == component.component_id
            assert content.source == component.source
            assert content.archive == archive
    with pytest.raises(ManifestError, match="does not belong"):
        snapshot.content_for(ArchiveId(uuid4()))


def test_transport_uses_only_its_allowlisted_fields(
    snapshot: SnapshotManifest, transport: TransportIndex
) -> None:
    record = json.loads(transport.to_json())
    record.update(
        source=snapshot.components[0].source.to_dict(), state=snapshot.state.value
    )
    record["archives"][0]["application_name"] = "Synthetic application"
    record["archives"][0]["parts"][0]["filename"] = "internal-name.txt"
    decoded = TransportIndex.from_dict(record)
    assert decoded == transport
    encoded = json.loads(decoded.to_json())
    assert set(encoded) == {
        "manifest_kind",
        "manifest_version",
        "archive_format_version",
        "repository_id",
        "server_id",
        "snapshot_id",
        "archives",
    }
    assert set(encoded["archives"][0]) == {
        "component_id",
        "archive_id",
        "ciphertext",
        "parts",
    }
    assert set(encoded["archives"][0]["parts"][0]) == {
        "part_id",
        "index",
        "size_bytes",
        "sha256",
    }
    assert "synthetic/data" not in decoded.to_json()
    assert "internal-name.txt" not in decoded.to_json()


@pytest.mark.parametrize("field", ["manifest_version", "archive_format_version"])
def test_unknown_versions_are_explicitly_rejected(
    snapshot: SnapshotManifest, transport: TransportIndex, field: str
) -> None:
    content = snapshot.content_for(transport.archives[0].archive_id)
    for manifest in (snapshot, transport, content):
        with pytest.raises(UnsupportedManifestVersion, match=f"Unsupported {field} 2"):
            type(manifest).from_dict({**manifest.to_dict(), field: 2})


@pytest.mark.parametrize("version", [None, True, "1", 1.0, 0, -1])
def test_malformed_versions_are_rejected(
    snapshot: SnapshotManifest, version: object
) -> None:
    with pytest.raises(
        ManifestError, match="manifest_version must be a positive integer"
    ):
        SnapshotManifest.from_dict({**snapshot.to_dict(), "manifest_version": version})


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("manifest_kind", "content"),
        ("repository_id", "not-a-uuid"),
        ("server_id", "00000000-0000-0000-0000-000000000000"),
        ("snapshot_id", None),
        ("timestamps", {"created_at": "2025-02-30T03:04:05Z"}),
        ("state", "published"),
        ("components", {}),
    ],
)
def test_malformed_snapshot_fields(
    snapshot: SnapshotManifest, field: str, invalid: object
) -> None:
    with pytest.raises(ManifestError):
        SnapshotManifest.from_dict({**snapshot.to_dict(), field: invalid})


@pytest.mark.parametrize(
    "invalid",
    [
        {"archive_id": "not-a-uuid"},
        {"captured_at": "2025-01-02T03:04:05"},
        {"payload": {"size_bytes": True, "sha256": "c" * 64}},
        {"payload": {"size_bytes": 10, "sha256": "b" * 63}},
    ],
)
def test_malformed_archive_metadata(
    transport: TransportIndex, snapshot: SnapshotManifest, invalid: dict
) -> None:
    content = snapshot.content_for(transport.archives[0].archive_id)
    fields = content.to_dict()
    fields["archive"] = {**content.archive.to_dict(), **invalid}
    with pytest.raises(ManifestError):
        ContentManifest.from_dict(fields)


@pytest.mark.parametrize(
    "manifest_json", ["[]", "{", '{"manifest_version":1,"manifest_version":2}', "NaN"]
)
def test_malformed_manifest_json(manifest_json: str) -> None:
    with pytest.raises(ManifestError):
        SnapshotManifest.from_json(manifest_json)


def test_backup_states_and_immutable_records(
    snapshot: SnapshotManifest, transport: TransportIndex
) -> None:
    pending = replace(snapshot.components[0], archives=())
    components = (pending, *snapshot.components[1:])
    draft = replace(
        snapshot,
        state=BackupState.DRAFT,
        timestamps=BackupTimestamps(snapshot.timestamps.created_at),
        components=components,
    )
    incomplete = replace(snapshot, state=BackupState.INCOMPLETE, components=components)
    assert SnapshotManifest.from_json(draft.to_json()) == draft
    assert SnapshotManifest.from_json(incomplete.to_json()) == incomplete
    with pytest.raises(ManifestError, match="requires archives for every component"):
        replace(incomplete, state=BackupState.COMPLETED)
    with pytest.raises(ManifestError, match="finished_at"):
        replace(draft, state=BackupState.INCOMPLETE)
    with pytest.raises(ManifestError, match="finished_at"):
        replace(snapshot, state=BackupState.DRAFT)
    with pytest.raises(ManifestError, match="requires a completed snapshot"):
        transport.validate_against(incomplete)
    with pytest.raises(FrozenInstanceError):
        snapshot.state = BackupState.INCOMPLETE


def test_capture_timestamps_must_fit_the_snapshot(snapshot: SnapshotManifest) -> None:
    with pytest.raises(ManifestError, match="at or after created_at"):
        BackupTimestamps(
            snapshot.timestamps.created_at,
            snapshot.timestamps.created_at - timedelta(seconds=1),
        )
    component = snapshot.components[0]
    archive = replace(
        component.archives[0],
        captured_at=snapshot.timestamps.created_at + timedelta(hours=1),
    )
    with pytest.raises(ManifestError, match="outside the snapshot time range"):
        replace(
            snapshot,
            components=(
                replace(component, archives=(archive,)),
                *snapshot.components[1:],
            ),
        )


def test_duplicate_snapshot_identifiers(snapshot: SnapshotManifest) -> None:
    data, configuration = snapshot.components
    group = snapshot.consistency_groups[0]
    with pytest.raises(ManifestError, match="Duplicate identity ID"):
        SnapshotManifest.from_dict(
            {**snapshot.to_dict(), "server_id": str(snapshot.identity.repository_id)}
        )
    with pytest.raises(ManifestError, match="Duplicate component ID"):
        replace(snapshot, components=(data, data))
    with pytest.raises(ManifestError, match="Duplicate archive ID"):
        replace(
            snapshot, components=(data, replace(configuration, archives=data.archives))
        )
    with pytest.raises(ManifestError, match="Duplicate consistency group ID"):
        replace(snapshot, consistency_groups=(group, group))
    with pytest.raises(ManifestError, match="Duplicate group member ID"):
        replace(group, component_ids=(data.component_id, data.component_id))


def test_snapshot_reference_and_cycle_validation(snapshot: SnapshotManifest) -> None:
    data, configuration = snapshot.components
    unknown = ComponentId(uuid4())
    group = snapshot.consistency_groups[0]
    edge = snapshot.dependencies[0]
    with pytest.raises(ManifestError, match="group references an unknown component"):
        replace(
            snapshot, consistency_groups=(replace(group, component_ids=(unknown,)),)
        )
    with pytest.raises(
        ManifestError, match="dependency references an unknown component"
    ):
        replace(snapshot, dependencies=(replace(edge, requires_component_id=unknown),))
    with pytest.raises(ManifestError, match="Duplicate component dependency"):
        replace(snapshot, dependencies=(edge, edge))
    for edges in (
        (ComponentDependency(data.component_id, data.component_id),),
        (edge, ComponentDependency(configuration.component_id, data.component_id)),
    ):
        with pytest.raises(ManifestError, match="contain a cycle"):
            replace(snapshot, dependencies=edges)


def test_index_must_bind_each_archive_to_its_snapshot_and_component(
    snapshot: SnapshotManifest, transport: TransportIndex
) -> None:
    first, *other = transport.archives
    with pytest.raises(ManifestError, match="different snapshot"):
        replace(
            transport, identity=replace(transport.identity, server_id=ServerId(uuid4()))
        ).validate_against(snapshot)
    for archives in (
        (first,),
        (replace(first, component_id=other[0].component_id), *other),
        (replace(first, archive_id=ArchiveId(uuid4())), *other),
    ):
        with pytest.raises(ManifestError, match="does not match the snapshot archives"):
            replace(transport, archives=archives).validate_against(snapshot)


def test_duplicate_transport_ids_and_part_integrity(transport: TransportIndex) -> None:
    archive, second_archive, _ = transport.archives
    first, second = archive.parts
    with pytest.raises(ManifestError, match="Duplicate archive ID"):
        replace(transport, archives=(archive, archive))
    with pytest.raises(ManifestError, match="Duplicate part ID"):
        replace(
            transport, archives=(archive, replace(second_archive, parts=archive.parts))
        )
    with pytest.raises(ManifestError, match="Duplicate part ID"):
        replace(archive, parts=(first, replace(second, part_id=first.part_id)))
    with pytest.raises(ManifestError, match="Parts must be contiguous"):
        replace(archive, parts=(second, first))
    with pytest.raises(ManifestError, match="Part sizes must add up"):
        replace(archive, parts=(first,))
    with pytest.raises(ManifestError, match="single part must match"):
        replace(
            archive,
            ciphertext=ArchiveIntegrity(first.integrity.size_bytes, "d" * 64),
            parts=(first,),
        )

    unsplit = replace(archive, ciphertext=first.integrity, parts=(first,))
    assert TransportArchive.from_dict(unsplit.to_dict()) == unsplit
