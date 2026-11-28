"""Version 1 signed catalog packages and provider-independent object records."""

import hashlib
import json
import re
import struct
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from itertools import islice
from pathlib import Path
from typing import Self
from uuid import UUID

from .archive_parts import _regular_file
from .errors import ArchiveError
from .manifests import (
    ArchiveIntegrity,
    RepositoryId,
    ServerId,
    SnapshotIdentity,
    _format_timestamp,
    _load_json,
    _parse_id,
    _timestamp,
    _validate_timestamp,
)
from .signatures import (
    MAX_SIGNATURE_BYTES,
    _PublicKey,
    _sign_bytes,
    _trusted_key,
    _verify_index_signature,
)
from .snapshot_transfer import _cancel_guard
from .storage_provider import (
    CancellationCheck,
    IntegrityError,
    MetadataObject,
    ObjectId,
    ObjectSpec,
    ProviderError,
    ResourceLimitExceeded,
    metadata_object_id,
)

MAX_CATALOG_JSON_BYTES = 4 * 1024**2
MAX_CATALOG_SNAPSHOTS = 1024
MAX_CATALOG_OBJECTS = 16_384
_MAGIC = b"TELEGA-CATALOG-1\n"
_LENGTHS = struct.Struct(">II")
_HEADER_SIZE = len(_MAGIC) + _LENGTHS.size
MAX_CATALOG_PACKAGE_BYTES = _HEADER_SIZE + MAX_CATALOG_JSON_BYTES + MAX_SIGNATURE_BYTES
_DIGEST = re.compile(r"[0-9a-f]{64}")
_FILE_ID = re.compile(r"[A-Za-z0-9_=-]{1,4096}")


class CatalogConflict(IntegrityError):
    """A catalog conflicts with an already trusted snapshot or generation."""


class CatalogRollback(CatalogConflict):
    """A catalog is older than an independently trusted checkpoint."""


class CatalogVerification(StrEnum):
    ACKNOWLEDGED = "acknowledged"
    CACHED = "cached_bytes_verified"
    INDEPENDENT = "independently_retrieved_bytes_verified"


class CatalogFreshness(StrEnum):
    UNVERIFIED = "unverified"
    CHECKPOINT_VERIFIED = "checkpoint_verified"


@dataclass(frozen=True, slots=True)
class CatalogScope:
    repository_id: RepositoryId
    server_id: ServerId

    def __post_init__(self) -> None:
        for identifier in (self.repository_id, self.server_id):
            if not isinstance(identifier, UUID) or identifier.version != 4:
                raise IntegrityError("Invalid catalog scope identity.")
        if self.repository_id.int == self.server_id.int:
            raise IntegrityError("Catalog repository and server IDs must be distinct.")

    def to_dict(self) -> dict[str, object]:
        return {
            "repository_id": str(self.repository_id),
            "server_id": str(self.server_id),
        }

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _fields(value, "repository_id", "server_id")
        return cls(
            RepositoryId(_parse_id(fields["repository_id"], "repository_id")),
            ServerId(_parse_id(fields["server_id"], "server_id")),
        )

    def contains(self, identity: SnapshotIdentity) -> bool:
        return (identity.repository_id, identity.server_id) == (
            self.repository_id,
            self.server_id,
        )


@dataclass(frozen=True, slots=True)
class TelegramLocation:
    chat_id: int = field(repr=False)
    message_id: int = field(repr=False)
    bot_id: int = field(repr=False)
    file_id: str = field(repr=False)
    file_unique_id: str = field(repr=False)

    def __post_init__(self) -> None:
        _telegram_integer(self.chat_id, negative=True)
        _telegram_integer(self.message_id)
        _telegram_integer(self.bot_id)
        if (
            not isinstance(self.file_id, str)
            or not _FILE_ID.fullmatch(self.file_id)
            or not isinstance(self.file_unique_id, str)
            or not _FILE_ID.fullmatch(self.file_unique_id)
            or self.file_id == self.file_unique_id
        ):
            raise IntegrityError("Invalid Telegram catalog file identifiers.")

    def to_dict(self) -> dict[str, object]:
        return {
            "provider": "telegram",
            "chat_id": self.chat_id,
            "message_id": self.message_id,
            "bot_id": self.bot_id,
            "file_id": self.file_id,
            "file_unique_id": self.file_unique_id,
        }

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _fields(
            value,
            "provider",
            "chat_id",
            "message_id",
            "bot_id",
            "file_id",
            "file_unique_id",
        )
        if fields["provider"] != "telegram":
            raise IntegrityError("Invalid Telegram catalog location.")
        file_id, unique_id = fields["file_id"], fields["file_unique_id"]
        if not isinstance(file_id, str) or not isinstance(unique_id, str):
            raise IntegrityError("Invalid Telegram catalog file identifiers.")
        return cls(
            _telegram_integer(fields["chat_id"], negative=True),
            _telegram_integer(fields["message_id"]),
            _telegram_integer(fields["bot_id"]),
            file_id,
            unique_id,
        )


@dataclass(frozen=True, slots=True)
class OpaqueLocation:
    """A version 1 locator for a provider that uses a single opaque object handle."""

    provider: str
    handle: str = field(repr=False)

    def __post_init__(self) -> None:
        if (
            not isinstance(self.provider, str)
            or self.provider == "telegram"
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", self.provider)
            or not isinstance(self.handle, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,512}", self.handle)
        ):
            raise IntegrityError("Invalid opaque provider location.")

    def to_dict(self) -> dict[str, object]:
        return {"provider": self.provider, "handle": self.handle}


@dataclass(frozen=True, slots=True)
class CatalogObject:
    spec: ObjectSpec
    location: TelegramLocation | OpaqueLocation

    def __post_init__(self) -> None:
        if (
            not isinstance(self.spec, ObjectSpec)
            or not isinstance(self.spec.object_id, UUID)
            or self.spec.object_id.version not in (4, 5)
            or not isinstance(self.spec.integrity, ArchiveIntegrity)
            or not isinstance(self.location, (TelegramLocation, OpaqueLocation))
        ):
            raise IntegrityError("Invalid catalog object reference.")

    def to_dict(self) -> dict[str, object]:
        return {
            "object_id": str(self.spec.object_id),
            **self.spec.integrity.to_dict(),
            "location": self.location.to_dict(),
        }

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _fields(value, "object_id", "size_bytes", "sha256", "location")
        location = fields["location"]
        if isinstance(location, dict) and location.get("provider") == "telegram":
            parsed: TelegramLocation | OpaqueLocation = TelegramLocation.from_dict(
                location
            )
        else:
            opaque = _fields(location, "provider", "handle")
            provider, handle = opaque["provider"], opaque["handle"]
            if not isinstance(provider, str) or not isinstance(handle, str):
                raise IntegrityError("Invalid opaque provider location.")
            parsed = OpaqueLocation(provider, handle)
        return cls(
            ObjectSpec(
                ObjectId(_uuid(fields["object_id"], (4, 5))),
                ArchiveIntegrity.from_dict(fields),
            ),
            parsed,
        )


@dataclass(frozen=True, slots=True)
class CatalogSnapshot:
    identity: SnapshotIdentity
    recorded_at: datetime
    objects: tuple[CatalogObject, ...]
    verification: CatalogVerification
    upload_origin: UUID | None = None

    def __post_init__(self) -> None:
        _validate_timestamp(self.recorded_at, "recorded_at")
        if not isinstance(self.identity, SnapshotIdentity) or not isinstance(
            self.verification, CatalogVerification
        ):
            raise IntegrityError("Invalid catalog snapshot record.")
        if (
            not isinstance(self.objects, tuple)
            or not 4 <= len(self.objects) <= MAX_CATALOG_OBJECTS
        ):
            raise IntegrityError("A catalog snapshot requires its complete object set.")
        if any(not isinstance(item, CatalogObject) for item in self.objects):
            raise IntegrityError("Invalid catalog snapshot object.")
        identifiers = {item.spec.object_id for item in self.objects}
        metadata = {metadata_object_id(self.identity, role) for role in MetadataObject}
        if (
            len(identifiers) != len(self.objects)
            or not metadata <= identifiers
            or any(identifier.version != 4 for identifier in identifiers - metadata)
        ):
            raise IntegrityError("Catalog metadata or object membership is invalid.")
        if self.upload_origin is not None and (
            not isinstance(self.upload_origin, UUID) or self.upload_origin.version != 4
        ):
            raise IntegrityError("Invalid catalog upload origin.")

    @property
    def index_object_id(self) -> ObjectId:
        return metadata_object_id(self.identity, MetadataObject.INDEX)

    def to_dict(self) -> dict[str, object]:
        return {
            "identity": self.identity.to_dict(),
            "recorded_at": _format_timestamp(self.recorded_at),
            "transport_index_object_id": str(self.index_object_id),
            "upload_state": "complete",
            "verification": self.verification.value,
            "upload_origin": str(self.upload_origin) if self.upload_origin else None,
            "objects": [item.to_dict() for item in self.objects],
        }

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _fields(
            value,
            "identity",
            "recorded_at",
            "transport_index_object_id",
            "upload_state",
            "verification",
            "upload_origin",
            "objects",
        )
        if fields["upload_state"] != "complete":
            raise IntegrityError(
                "Only acknowledged, complete snapshots can enter the catalog."
            )
        identity = SnapshotIdentity.from_dict(
            _fields(fields["identity"], "repository_id", "server_id", "snapshot_id")
        )
        if fields["transport_index_object_id"] != str(
            metadata_object_id(identity, MetadataObject.INDEX)
        ):
            raise IntegrityError(
                "The transport index is inconsistent with the snapshot identity."
            )
        origin, verification = fields["upload_origin"], fields["verification"]
        if not isinstance(verification, str):
            raise IntegrityError("Invalid catalog verification state.")
        return cls(
            identity,
            _timestamp(fields["recorded_at"], "recorded_at"),
            tuple(
                CatalogObject.from_dict(item)
                for item in _items(fields["objects"], MAX_CATALOG_OBJECTS)
            ),
            CatalogVerification(verification),
            _uuid(origin, (4,)) if origin is not None else None,
        )


@dataclass(frozen=True, slots=True)
class RemoteCatalog:
    scope: CatalogScope
    generation: int
    created_at: datetime
    signing_key_id: str
    snapshots: tuple[CatalogSnapshot, ...]
    previous_digest: str | None = None
    previous_package: CatalogObject | None = None

    def __post_init__(self) -> None:
        _generation(self.generation)
        _validate_timestamp(self.created_at, "created_at")
        _digest(self.signing_key_id)
        if not isinstance(self.scope, CatalogScope):
            raise IntegrityError("Invalid catalog scope.")
        if self.generation == 1:
            if self.previous_digest is not None or self.previous_package is not None:
                raise IntegrityError(
                    "The initial catalog cannot reference a predecessor."
                )
        else:
            _digest(self.previous_digest)
            if (
                not isinstance(self.previous_package, CatalogObject)
                or self.previous_package.spec.object_id.version != 4
                or self.previous_package.spec.integrity.size_bytes
                > MAX_CATALOG_PACKAGE_BYTES
            ):
                raise IntegrityError(
                    "A catalog successor requires a bounded predecessor reference."
                )
        if (
            not isinstance(self.snapshots, tuple)
            or not self.generation <= len(self.snapshots) <= MAX_CATALOG_SNAPSHOTS
        ):
            raise IntegrityError(
                "The catalog snapshot count is outside its permitted bounds."
            )
        identities = set()
        object_count = 0
        for snapshot in self.snapshots:
            if (
                not isinstance(snapshot, CatalogSnapshot)
                or not self.scope.contains(snapshot.identity)
                or snapshot.identity in identities
                or snapshot.recorded_at > self.created_at
            ):
                raise IntegrityError(
                    "The catalog contains a duplicate, out-of-scope or invalid snapshot."
                )
            identities.add(snapshot.identity)
            object_count += len(snapshot.objects)
        if object_count > MAX_CATALOG_OBJECTS:
            raise IntegrityError("The catalog exceeds the total object limit.")

    def to_dict(self) -> dict[str, object]:
        return {
            "format_version": 1,
            "scope": self.scope.to_dict(),
            "generation": self.generation,
            "created_at": _format_timestamp(self.created_at),
            "signing_key_id": self.signing_key_id,
            "previous_digest": self.previous_digest,
            "previous_package": self.previous_package.to_dict()
            if self.previous_package
            else None,
            "snapshots": [snapshot.to_dict() for snapshot in self.snapshots],
        }

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _fields(
            value,
            "format_version",
            "scope",
            "generation",
            "created_at",
            "signing_key_id",
            "previous_digest",
            "previous_package",
            "snapshots",
        )
        _version(fields["format_version"])
        previous, digest = fields["previous_package"], fields["previous_digest"]
        snapshots = _items(fields["snapshots"], MAX_CATALOG_SNAPSHOTS)
        # Enforce the total before constructing object records.
        count = sum(
            len(_items(item.get("objects"), MAX_CATALOG_OBJECTS))
            for item in snapshots
            if isinstance(item, dict)
        )
        if count > MAX_CATALOG_OBJECTS:
            raise IntegrityError("The catalog exceeds the total object limit.")
        return cls(
            CatalogScope.from_dict(fields["scope"]),
            _generation(fields["generation"]),
            _timestamp(fields["created_at"], "created_at"),
            _digest(fields["signing_key_id"]),
            tuple(CatalogSnapshot.from_dict(item) for item in snapshots),
            _digest(digest) if digest is not None else None,
            CatalogObject.from_dict(previous) if previous is not None else None,
        )


@dataclass(frozen=True, slots=True)
class CatalogCheckpoint:
    scope: CatalogScope
    generation: int
    digest: str

    def __post_init__(self) -> None:
        _generation(self.generation)
        _digest(self.digest)

    def to_dict(self) -> dict[str, object]:
        return {
            "scope": self.scope.to_dict(),
            "generation": self.generation,
            "digest": self.digest,
        }

    @classmethod
    def from_dict(cls, value: object) -> Self:
        fields = _fields(value, "scope", "generation", "digest")
        return cls(
            CatalogScope.from_dict(fields["scope"]),
            _generation(fields["generation"]),
            _digest(fields["digest"]),
        )


@dataclass(frozen=True, slots=True)
class SignedCatalog:
    catalog: RemoteCatalog
    message: bytes = field(repr=False)
    signature: bytes = field(repr=False)

    @property
    def checkpoint(self) -> CatalogCheckpoint:
        return CatalogCheckpoint(
            self.catalog.scope,
            self.catalog.generation,
            hashlib.sha256(self.message).hexdigest(),
        )

    def package(self) -> bytes:
        return (
            _MAGIC
            + _LENGTHS.pack(len(self.message), len(self.signature))
            + self.message
            + self.signature
        )


def sign_catalog(
    catalog: RemoteCatalog,
    signing_key: Path,
    public_key: Path,
    *,
    cancelled: CancellationCheck | None = None,
) -> SignedCatalog:
    key = _trusted_key(public_key)
    if catalog.signing_key_id != key.fingerprint:
        raise IntegrityError(
            "The catalog signing key identity differs from the chosen public key."
        )
    message = _json_bytes(catalog.to_dict(), limit=MAX_CATALOG_JSON_BYTES)
    signature = _sign_bytes(
        message,
        signing_key,
        "Telega Backup remote catalog v1",
        _cancel_guard(cancelled),
    )
    return verify_catalog(
        SignedCatalog(catalog, message, signature).package(),
        (key,),
        cancelled=cancelled,
    )


def verify_catalog(
    package: bytes,
    trusted_keys: Iterable[Path | _PublicKey],
    *,
    cancelled: CancellationCheck | None = None,
) -> SignedCatalog:
    if (
        type(package) is not bytes
        or not _HEADER_SIZE < len(package) <= MAX_CATALOG_PACKAGE_BYTES
        or not package.startswith(_MAGIC)
    ):
        raise IntegrityError("Invalid or oversized catalog package.")
    message_size, signature_size = _LENGTHS.unpack_from(package, len(_MAGIC))
    if (
        not 0 < message_size <= MAX_CATALOG_JSON_BYTES
        or not 0 < signature_size <= MAX_SIGNATURE_BYTES
        or _HEADER_SIZE + message_size + signature_size != len(package)
    ):
        raise IntegrityError("Invalid catalog package lengths.")
    message = package[_HEADER_SIZE : _HEADER_SIZE + message_size]
    signature = package[_HEADER_SIZE + message_size :]
    try:
        keys = tuple(_trusted_key(key) for key in islice(trusted_keys, 17))
        if not 1 <= len(keys) <= 16:
            raise IntegrityError(
                "Supply between one and sixteen independently trusted catalog keys."
            )
        signer = _verify_index_signature(
            message, signature, keys, _cancel_guard(cancelled)
        )
    except ProviderError:
        raise
    except ArchiveError:
        raise IntegrityError("The remote catalog signature did not verify.") from None
    try:
        catalog = RemoteCatalog.from_dict(_load_json(message.decode("utf-8")))
    except (TypeError, ValueError, RecursionError):
        raise IntegrityError("The signed catalog metadata is invalid.") from None
    if catalog.signing_key_id != signer:
        raise IntegrityError(
            "The catalog signing key identifier does not match the signature."
        )
    return SignedCatalog(catalog, message, signature)


def read_catalog_package(path: Path) -> bytes:
    """Read a manually supplied package without following the last path component."""
    with _regular_file(path, "catalog package") as stream:
        result = stream.read(MAX_CATALOG_PACKAGE_BYTES + 1)
    if len(result) > MAX_CATALOG_PACKAGE_BYTES:
        raise ResourceLimitExceeded("The supplied catalog package is too large.")
    return result


def _validate_successor(current: SignedCatalog, previous: SignedCatalog) -> None:
    child, parent = current.catalog, previous.catalog
    if (
        child.scope != parent.scope
        or child.generation != parent.generation + 1
        or child.previous_digest != previous.checkpoint.digest
        or child.created_at < parent.created_at
        or child.snapshots[: len(parent.snapshots)] != parent.snapshots
        or len(child.snapshots) <= len(parent.snapshots)
    ):
        raise CatalogConflict(
            "The catalog does not append to its authenticated predecessor."
        )


def _json_bytes(fields: dict[str, object], *, limit: int | None = None) -> bytes:
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"))
    if limit is None:
        return encoder.encode(fields).encode("utf-8")
    message = bytearray()
    for fragment in encoder.iterencode(fields):
        data = fragment.encode("utf-8")
        if len(message) + len(data) > limit:
            raise ResourceLimitExceeded(
                "The signed catalog exceeds the metadata limit."
            )
        message.extend(data)
    return bytes(message)


def _fields(value: object, *names: str) -> dict[str, object]:
    if not isinstance(value, dict) or value.keys() != set(names):
        raise IntegrityError("Invalid catalog metadata fields.")
    return value


def _items(value: object, limit: int) -> list[object]:
    if not isinstance(value, list) or len(value) > limit:
        raise IntegrityError("Invalid catalog metadata list.")
    return value


def _uuid(value: object, versions: tuple[int, ...]) -> UUID:
    if isinstance(value, str) and len(value) == 36:
        try:
            identifier = UUID(value)
        except ValueError:
            pass
        else:
            if identifier.version in versions and str(identifier) == value:
                return identifier
    raise IntegrityError("Invalid catalog object or origin identifier.")


def _telegram_integer(value: object, *, negative: bool = False) -> int:
    if type(value) is not int or not 0 < (-value if negative else value) < 2**52:
        raise IntegrityError("Invalid Telegram catalog identifier.")
    return value


def _generation(value: object) -> int:
    if type(value) is not int or not 1 <= value <= MAX_CATALOG_SNAPSHOTS:
        raise IntegrityError("Invalid catalog generation.")
    return value


def _digest(value: object) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise IntegrityError("Invalid catalog SHA-256 digest.")
    return value


def _version(value: object) -> None:
    if type(value) is not int or value != 1:
        raise IntegrityError("Unsupported catalog metadata version.")
