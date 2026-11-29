"""In-memory browsing results and file selections for version 1 recovery."""

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Literal

from .errors import ArchiveError
from .manifests import ArchiveId, ComponentId, SnapshotIdentity
from .safe_tar import ArchiveEntry, ArchiveEntryKind, _parts
from .storage_provider import IntegrityError, ObjectNotFound, UnsafeStoragePath


def _selection_path(path: str) -> str:
    if path in (".", "./"):
        return "."
    try:
        return "/".join(_parts(path.removesuffix("/")))
    except (ArchiveError, TypeError, AttributeError, UnicodeError):
        raise UnsafeStoragePath("Select a safe relative archive path.") from None


@dataclass(frozen=True, slots=True)
class ArchiveContents:
    """An in-memory listing returned after the entire archive authenticates."""

    identity: SnapshotIdentity
    component_id: ComponentId
    archive_id: ArchiveId
    signed_index_sha256: str
    ciphertext_bytes_processed: int
    entries: tuple[ArchiveEntry, ...] = field(repr=False)

    def children(self, directory: str = ".") -> Iterator[ArchiveEntry]:
        """Yield direct children of an archive directory without following links."""
        relative = _selection_path(directory)
        prefix = "" if relative == "." else relative + "/"
        if relative != "." and not any(
            item.path == relative and item.kind is ArchiveEntryKind.DIRECTORY
            for item in self.entries
        ):
            raise ObjectNotFound("The browsing path is absent or is not a directory.")
        return (
            item
            for item in self.entries
            if item.path != "."
            and item.path.startswith(prefix)
            and "/" not in item.path[len(prefix) :]
        )

    def search(
        self,
        query: str,
        *,
        by: Literal["filename", "path"] = "filename",
        case_sensitive: bool = False,
    ) -> Iterator[ArchiveEntry]:
        """Search filenames or archive-relative paths with Unicode case folding."""
        if by not in ("filename", "path"):
            raise ValueError("Search by filename or relative path.")
        needle = query if case_sensitive else query.casefold()
        for item in self.entries:
            if item.path == ".":
                continue
            candidate = item.path.rsplit("/", 1)[-1] if by == "filename" else item.path
            if needle in (candidate if case_sensitive else candidate.casefold()):
                yield item


@dataclass(frozen=True, slots=True)
class ArchiveSelection:
    """Select literal paths in an authenticated archive. Directories recurse."""

    contents: ArchiveContents
    paths: tuple[str, ...] = field(repr=False)


@dataclass(frozen=True, slots=True)
class ArchiveSelectionPreview:
    archive_id: ArchiveId
    requested_paths: tuple[str, ...] = field(repr=False)
    included_paths: tuple[str, ...] = field(repr=False)
    hardlink_dependencies: tuple[str, ...] = field(repr=False)
    selected_logical_bytes: int
    selected_stored_bytes: int
    contains_symlinks: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "archive_id": str(self.archive_id),
            "requested_paths": self.requested_paths,
            "included_paths": self.included_paths,
            "hardlink_dependencies": self.hardlink_dependencies,
            "selected_logical_bytes": self.selected_logical_bytes,
            "selected_stored_bytes": self.selected_stored_bytes,
            "contains_symlinks": self.contains_symlinks,
        }


def _resolve(selection: ArchiveSelection) -> ArchiveSelectionPreview:
    if not selection.paths:
        raise ObjectNotFound("Select at least one file or directory in the archive.")
    rows = selection.contents.entries
    inventory = {item.path: item for item in rows}
    if len(rows) != len(inventory) or any(
        _selection_path(path) != path for path in inventory
    ):
        raise IntegrityError(
            "The browsing results contain conflicting or invalid entries."
        )
    requested = tuple(dict.fromkeys(_selection_path(path) for path in selection.paths))
    if any(path not in inventory and path != "." for path in requested):
        raise ObjectNotFound(
            "A selected path is absent from the authenticated archive."
        )

    directories = {
        path
        for path in requested
        if path != "." and inventory[path].kind is ArchiveEntryKind.DIRECTORY
    }
    selected = set(requested).intersection(inventory)
    select_root = "." in requested
    for path in inventory:
        if select_root or any(parent in directories for parent in _ancestors(path)):
            selected.add(path)

    dependencies = set()
    for path in selected:
        member = inventory[path]
        if member.kind is not ArchiveEntryKind.HARDLINK:
            continue
        target = (
            inventory.get(member.link_target)
            if member.link_target is not None
            else None
        )
        if target is None or target.kind is not ArchiveEntryKind.FILE:
            raise IntegrityError(
                "A selected hard link has no authenticated regular target."
            )
        if target.path not in selected:
            dependencies.add(target.path)

    included = selected | dependencies
    for path in tuple(included):
        for parent in _ancestors(path):
            entry = inventory.get(parent)
            if entry is None or entry.kind is not ArchiveEntryKind.DIRECTORY:
                raise IntegrityError("A selected path has an invalid archive parent.")
            included.add(parent)
    if "." in inventory:
        included.add(".")

    files = [
        inventory[path]
        for path in included
        if inventory[path].kind is ArchiveEntryKind.FILE
    ]
    return ArchiveSelectionPreview(
        selection.contents.archive_id,
        requested,
        tuple(path for path in inventory if path in included),
        tuple(path for path in inventory if path in dependencies),
        sum(item.logical_bytes for item in files),
        sum(item.stored_bytes for item in files),
        any(inventory[path].kind is ArchiveEntryKind.SYMLINK for path in selected),
    )


def _ancestors(path: str) -> Iterator[str]:
    while "/" in path:
        path = path.rpartition("/")[0]
        yield path
