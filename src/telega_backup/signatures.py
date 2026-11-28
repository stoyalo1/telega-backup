"""Detached Minisign signatures with explicitly provisioned trust keys."""

import base64
import binascii
import fcntl
import hashlib
import os
import stat
import subprocess  # nosec B404
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from .archive import ArchiveError, _check_cancelled, _fd_path
from .archive_parts import _new_file, _regular_file, _sync_file
from .encrypted_archive import _Pipeline, _tool

_MAX_KEY_BYTES = 4096
MAX_SIGNATURE_BYTES = 16384


@dataclass(frozen=True)
class _PublicKey:
    encoded: str
    fingerprint: str


def _trusted_key(path: str | os.PathLike[str] | _PublicKey) -> _PublicKey:
    if isinstance(path, _PublicKey):
        parsed = _decode_public_key(path.encoded)
        if parsed != path:
            raise ArchiveError("Invalid Minisign public key fingerprint.")
        return parsed
    with _regular_file(path, "trusted Minisign public key") as key:
        text = key.read(_MAX_KEY_BYTES + 1)
    if len(text) > _MAX_KEY_BYTES:
        raise ArchiveError("The trusted Minisign public key is too large.")
    try:
        _, raw_key = text.splitlines()
        encoded = raw_key.decode("ascii")
    except ValueError:
        raise ArchiveError("Invalid Minisign public key file.") from None
    return _decode_public_key(encoded)


def _decode_public_key(encoded: str) -> _PublicKey:
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise ArchiveError("Invalid Minisign public key file.") from None
    if len(raw) != 42 or raw[:2] != b"Ed":
        raise ArchiveError("Invalid Minisign public key file.")
    return _PublicKey(
        base64.b64encode(raw).decode("ascii"), hashlib.sha256(raw).hexdigest()
    )


def _sign_index(
    index: Path,
    signature: Path,
    signing_key: str | os.PathLike[str] | BinaryIO,
    cancelled: Callable[[], bool] | None,
) -> None:
    opened = (
        _regular_file(signing_key, "Minisign signing key")
        if isinstance(signing_key, (str, os.PathLike))
        else nullcontext(signing_key)
    )
    with opened as key:
        with (
            _regular_file(index, "finalized transport index") as message,
            _new_file(signature) as signed,
        ):
            _sign_detached(
                message, signed, key, "Telega Backup transport index v1", cancelled
            )
            _sync_file(signed)


def _sign_bytes(
    data: bytes, signing_key: Path, comment: str, cancelled: Callable[[], bool] | None
) -> bytes:
    with (
        _regular_file(signing_key, "Minisign signing key") as key,
        _sealed_input(data) as message,
        os.fdopen(
            os.memfd_create("telega-backup-signature", os.MFD_CLOEXEC), "w+b"
        ) as signature,
    ):
        _sign_detached(message, signature, key, comment, cancelled)
        signature.seek(0)
        return signature.read(MAX_SIGNATURE_BYTES + 1)


def _sign_detached(
    message: BinaryIO,
    signed: BinaryIO,
    key: BinaryIO,
    comment: str,
    cancelled: Callable[[], bool] | None,
) -> None:
    attributes = os.fstat(key.fileno())
    if attributes.st_uid != os.geteuid() or stat.S_IMODE(attributes.st_mode) & 0o077:
        raise ArchiveError(
            "The Minisign signing key must be owned by the current user with owner-only permissions."
        )
    with ExitStack() as children:
        pipeline = _Pipeline(children, cancelled)
        pipeline.start(
            "Minisign signing",
            [
                _tool("minisign"),
                "-S",
                "-q",
                "-s",
                str(_fd_path(key.fileno())),
                "-m",
                str(_fd_path(message.fileno())),
                "-x",
                str(_fd_path(signed.fileno())),
                "-t",
                comment,
            ],
            stdout=subprocess.DEVNULL,
            pass_fds=(key.fileno(), message.fileno(), signed.fileno()),
        )
        pipeline.wait()


def _verify_index_signature(
    index: bytes,
    signature: bytes,
    trusted_keys: tuple[_PublicKey, ...],
    cancelled: Callable[[], bool] | None,
) -> str:
    if not trusted_keys:
        raise ArchiveError(
            "At least one independently trusted Minisign public key is required."
        )
    minisign = _tool("minisign")
    # Verify exactly the immutable bytes later parsed by the caller.
    with _sealed_input(index) as message, _sealed_input(signature) as signed:
        for key in trusted_keys:
            _check_cancelled(cancelled)
            with ExitStack() as children:
                pipeline = _Pipeline(children, cancelled)
                pipeline.start(
                    "Minisign verification",
                    [
                        minisign,
                        "-V",
                        "-q",
                        "-P",
                        key.encoded,
                        "-m",
                        str(_fd_path(message.fileno())),
                        "-x",
                        str(_fd_path(signed.fileno())),
                    ],
                    stdout=subprocess.DEVNULL,
                    pass_fds=(message.fileno(), signed.fileno()),
                )
                try:
                    pipeline.wait()
                except ArchiveError:
                    _check_cancelled(cancelled)
                    continue
                return key.fingerprint
    raise ArchiveError(
        "The transport index signature did not verify with a trusted key."
    )


@contextmanager
def _sealed_input(data: bytes) -> Iterator[BinaryIO]:
    fd = os.memfd_create(
        "telega-backup-metadata", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    )
    with os.fdopen(fd, "w+b") as stream:
        stream.write(data)
        stream.flush()
        # Some Python builds omit these stable constants from Linux's fcntl ABI.
        add_seals = getattr(fcntl, "F_ADD_SEALS", 1033)
        seal_writes_and_size = 0x0F
        fcntl.fcntl(fd, add_seals, seal_writes_and_size)
        stream.seek(0)
        yield stream
