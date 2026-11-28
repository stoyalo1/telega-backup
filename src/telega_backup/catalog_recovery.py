"""Portable public trust and independent freshness checkpoints for catalogs."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import Self

from .archive_parts import _regular_file
from .catalog import (
    MAX_CATALOG_PACKAGE_BYTES,
    CatalogCheckpoint,
    CatalogConflict,
    CatalogFreshness,
    CatalogObject,
    CatalogRollback,
    CatalogScope,
    SignedCatalog,
    _fields,
    _items,
    _json_bytes,
    _validate_successor,
    _version,
    verify_catalog,
)
from .errors import ArchiveError
from .manifests import _load_json
from .signatures import _decode_public_key, _PublicKey, _trusted_key
from .snapshot import _integrity
from .storage_provider import CancellationCheck, IntegrityError, ResourceLimitExceeded

MAX_BOOTSTRAP_BYTES = 64 * 1024
MAX_PREDECESSORS = 32
_MAX_KEYS = 16


@dataclass(frozen=True, slots=True)
class RecoveryConfiguration:
    """Provision this public-key and checkpoint record independently of storage."""

    scope: CatalogScope
    catalog_keys: tuple[_PublicKey, ...]
    snapshot_keys: tuple[_PublicKey, ...]
    checkpoint: CatalogCheckpoint | None = None
    reference: CatalogObject | None = None

    def __post_init__(self) -> None:
        for keys in (self.catalog_keys, self.snapshot_keys):
            if (
                not isinstance(keys, tuple)
                or not 1 <= len(keys) <= _MAX_KEYS
                or any(not isinstance(key, _PublicKey) for key in keys)
            ):
                raise IntegrityError(
                    "Supply independently trusted catalog and snapshot public keys."
                )
        if self.checkpoint is not None and self.checkpoint.scope != self.scope:
            raise CatalogConflict(
                "The trusted checkpoint belongs to a different catalog scope."
            )
        if self.reference is not None and (
            self.reference.spec.integrity.size_bytes > MAX_CATALOG_PACKAGE_BYTES
            or self.reference.spec.object_id.version != 4
        ):
            raise IntegrityError("Invalid bootstrap catalog reference.")

    @classmethod
    def from_public_keys(
        cls,
        scope: CatalogScope,
        *,
        catalog_public_keys: Iterable[Path],
        snapshot_public_keys: Iterable[Path],
        checkpoint: CatalogCheckpoint | None = None,
        reference: CatalogObject | None = None,
    ) -> Self:
        return cls(
            scope,
            tuple(
                _trusted_key(path)
                for path in islice(catalog_public_keys, _MAX_KEYS + 1)
            ),
            tuple(
                _trusted_key(path)
                for path in islice(snapshot_public_keys, _MAX_KEYS + 1)
            ),
            checkpoint,
            reference,
        )

    def to_json(self) -> bytes:
        """Serialize the independently kept configuration with public keys only."""
        return _json_bytes(
            {
                "format_version": 1,
                "scope": self.scope.to_dict(),
                "catalog_public_keys": [
                    _trusted_key(key).encoded for key in self.catalog_keys
                ],
                "snapshot_public_keys": [
                    _trusted_key(key).encoded for key in self.snapshot_keys
                ],
                "checkpoint": self.checkpoint.to_dict() if self.checkpoint else None,
                "reference": self.reference.to_dict() if self.reference else None,
            }
        )

    @classmethod
    def from_json(cls, data: bytes) -> Self:
        if type(data) is not bytes or not 0 < len(data) <= MAX_BOOTSTRAP_BYTES:
            raise ResourceLimitExceeded(
                "The recovery configuration size is outside its permitted bounds."
            )
        try:
            fields = _fields(
                _load_json(data.decode("utf-8")),
                "format_version",
                "scope",
                "catalog_public_keys",
                "snapshot_public_keys",
                "checkpoint",
                "reference",
            )
            _version(fields["format_version"])
            checkpoint, reference = fields["checkpoint"], fields["reference"]
            return cls(
                CatalogScope.from_dict(fields["scope"]),
                _keys(fields["catalog_public_keys"]),
                _keys(fields["snapshot_public_keys"]),
                CatalogCheckpoint.from_dict(checkpoint)
                if checkpoint is not None
                else None,
                CatalogObject.from_dict(reference) if reference is not None else None,
            )
        except IntegrityError:
            raise
        except (ArchiveError, TypeError, ValueError, RecursionError):
            raise IntegrityError("Invalid recovery configuration.") from None

    @classmethod
    def load(cls, path: Path) -> Self:
        with _regular_file(path, "recovery configuration") as stream:
            return cls.from_json(stream.read(MAX_BOOTSTRAP_BYTES + 1))

    def freshness(
        self,
        head: SignedCatalog,
        *,
        fetch_predecessor: Callable[[CatalogObject], bytes] | None = None,
        cancelled: CancellationCheck | None = None,
    ) -> CatalogFreshness:
        """Compare an authenticated head with independently retained trust evidence."""
        if head.catalog.scope != self.scope:
            raise CatalogConflict(
                "The catalog belongs to a different repository or server."
            )
        checkpoint = self.checkpoint
        if checkpoint is None:
            return CatalogFreshness.UNVERIFIED
        gap = head.catalog.generation - checkpoint.generation
        if gap < 0:
            raise CatalogRollback("The catalog is older than the trusted checkpoint.")
        if gap > MAX_PREDECESSORS:
            raise CatalogConflict(
                "The checkpoint gap is too large to verify in one recovery."
            )
        current = head
        for _ in range(gap):
            reference = current.catalog.previous_package
            if reference is None or fetch_predecessor is None:
                raise CatalogConflict(
                    "A catalog predecessor is needed to verify the trusted checkpoint."
                )
            package = fetch_predecessor(reference)
            if (
                type(package) is not bytes
                or len(package) != reference.spec.integrity.size_bytes
                or _integrity(package) != reference.spec.integrity
            ):
                raise IntegrityError(
                    "The predecessor package differs from its signed reference."
                )
            previous = verify_catalog(package, self.catalog_keys, cancelled=cancelled)
            _validate_successor(current, previous)
            current = previous
        if current.checkpoint != checkpoint:
            raise CatalogConflict("The catalog conflicts with the trusted checkpoint.")
        return CatalogFreshness.CHECKPOINT_VERIFIED


def _keys(value: object) -> tuple[_PublicKey, ...]:
    keys = []
    for item in _items(value, _MAX_KEYS):
        if not isinstance(item, str) or len(item) != 56:
            raise IntegrityError(
                "Invalid Minisign public key in the recovery configuration."
            )
        keys.append(_decode_public_key(item))
    return tuple(keys)
