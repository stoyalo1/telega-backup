"""Errors shared by archive and storage operations."""


class ArchiveError(RuntimeError):
    """An archive or snapshot operation could not be completed."""


class PublicationUncertain(ArchiveError):
    """The output is visible and preserved, but synchronization failed."""


class OutputExists(ArchiveError):
    """Atomic no-overwrite publication found an existing output."""


class StorageLimitExceeded(ArchiveError):
    """Space, quota or an application storage limit prevented the operation."""
