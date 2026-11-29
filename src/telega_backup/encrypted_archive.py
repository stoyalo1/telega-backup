"""Streaming encryption and local verification for synthetic TAR payloads."""

import hashlib
import os
import re
import selectors
import shutil
import stat
import subprocess  # nosec B404
import tarfile
from collections.abc import Callable, Generator, Iterable, Iterator
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO, Self, cast
from uuid import uuid4

from .archive import (
    _CANCELLATION_INTERVAL,
    _CHUNK_SIZE,
    ArchiveError,
    _check_cancelled,
    _fd_path,
    _open_directory,
    _prepare_tar_capture,
    _staged_output,
    _validate_member_count,
    _validate_member_headers,
)
from .manifests import (
    ArchiveId,
    ArchiveIntegrity,
    ArchiveMetadata,
    ComponentId,
    PartId,
    TransportArchive,
    TransportPart,
)
from .storage import DEFAULT_BUFFER_SIZE, StorageJob

DEFAULT_COMPRESSION_LEVEL = 3
DEFAULT_COMPRESSION_THREADS = 2
_X25519_RECIPIENT = re.compile(r"age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}")
_TAR_END_BLOCK = bytes(tarfile.BLOCKSIZE)


@dataclass(frozen=True)
class EncryptedArchive:
    """Protected payload metadata and the integrity of the encrypted output."""

    archive: ArchiveMetadata
    ciphertext: ArchiveIntegrity

    def transport_archive(
        self, component_id: ComponentId, part_id: PartId
    ) -> TransportArchive:
        """Describe the unsplit ciphertext in the existing transport schema."""
        return TransportArchive(
            component_id,
            self.archive.archive_id,
            self.ciphertext,
            (TransportPart(part_id, 1, self.ciphertext),),
        )


def create_encrypted_archive(
    source: str | os.PathLike[str],
    output: str | os.PathLike[str],
    *,
    recipients: Iterable[str],
    compression_level: int = DEFAULT_COMPRESSION_LEVEL,
    compression_threads: int = DEFAULT_COMPRESSION_THREADS,
    exclusions: Iterable[str] = (),
    cancelled: Callable[[], bool] | None = None,
) -> EncryptedArchive:
    """Capture a TAR, compress it and encrypt it without staging plaintext."""
    age_options = _recipient_arguments(recipients)
    if type(compression_level) is not int or not 1 <= compression_level <= 19:
        raise ArchiveError("Zstandard compression level must be in the range 1–19.")
    if type(compression_threads) is not int or compression_threads < 1:
        raise ArchiveError("Zstandard compression threads must be a positive integer.")

    with _prepare_tar_capture(source, output, exclusions, cancelled) as capture:
        payload = _stream_encrypted(
            capture.command,
            capture.source_fd,
            capture.expected_members,
            age_options,
            compression_level,
            compression_threads,
            capture.staging,
            cancelled,
        )
        ciphertext = _file_integrity(capture.staging, cancelled)
        metadata = ArchiveMetadata(ArchiveId(uuid4()), datetime.now(UTC), payload)
    return EncryptedArchive(metadata, ciphertext)


def _stream_encrypted(
    command: list[str],
    source_fd: int,
    expected_members: int,
    age_options: list[str],
    compression_level: int,
    compression_threads: int,
    output: BinaryIO | Callable[[bytes], None],
    cancelled: Callable[[], bool] | None,
    *,
    buffer_size: int = DEFAULT_BUFFER_SIZE,
) -> ArchiveIntegrity:
    with ExitStack() as children:
        pipeline = _Pipeline(children, cancelled)
        compressor = pipeline.start(
            "Zstandard compression",
            [
                _tool("zstd"),
                "-q",
                "--compress",
                "--stdout",
                f"-{compression_level}",
                f"-T{compression_threads}",
                "-",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        compressed = cast(BinaryIO, compressor.stdout)
        age = pipeline.start(
            "age encryption",
            [_tool("age"), "--encrypt", *age_options, "--", "-"],
            stdin=compressed,
            stdout=subprocess.PIPE if callable(output) else output,
        )
        compressed.close()
        tar = pipeline.start(
            "GNU TAR",
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=_fd_path(source_fd),
            pass_fds=(source_fd,),
        )
        compressor_input = cast(BinaryIO, compressor.stdin)
        with (
            selectors.DefaultSelector() as readable,
            selectors.DefaultSelector() as writable,
        ):
            readable.register(cast(BinaryIO, tar.stdout), selectors.EVENT_READ)
            readable.register(
                cast(BinaryIO, tar.stderr), selectors.EVENT_READ, "warning"
            )
            writable.register(compressor_input, selectors.EVENT_WRITE)
            os.set_blocking(compressor_input.fileno(), False)
            stream = _TarRelay(
                readable,
                writable,
                compressor_input.fileno(),
                pipeline,
                buffer_size,
                output if callable(output) else None,
            )
            if age.stdout is not None:
                stream.register_ciphertext(age.stdout.fileno())
            payload = _audit_stream(stream, expected_members, cancelled, buffer_size)
            writable.unregister(compressor_input)
            compressor_input.close()
            stream.finish()
        pipeline.wait()
    return payload


def _recipient_arguments(recipients: Iterable[str]) -> list[str]:
    addresses = (recipients,) if isinstance(recipients, str) else tuple(recipients)
    if not addresses or any(
        not isinstance(address, str) or _X25519_RECIPIENT.fullmatch(address) is None
        for address in addresses
    ):
        raise ArchiveError("Supply native age X25519 public recipients.")
    return [option for address in addresses for option in ("--recipient", address)]


def decrypt_test_archive(
    source: str | os.PathLike[str],
    output: str | os.PathLike[str],
    *,
    identity_file: str | os.PathLike[str],
    cancelled: Callable[[], bool] | None = None,
) -> ArchiveIntegrity:
    """Verify decryption and decompression on a trusted recovery machine."""
    output_path = Path(output)
    try:
        with (
            _input_file(identity_file, "recovery identity") as identity,
            _input_file(source, "encrypted archive") as ciphertext,
            _open_directory(output_path.parent.resolve(strict=True)) as output_fd,
            _staged_output(output_fd, output_path.name, cancelled) as (staging, _),
            ExitStack() as children,
        ):
            pipeline = _Pipeline(children, cancelled)
            _start_recovery(pipeline, identity.fileno(), ciphertext, staging)
            pipeline.wait()
            integrity = _file_integrity(staging, cancelled)
    except (OSError, ValueError) as error:
        detail = error.strerror if isinstance(error, OSError) else None
        raise ArchiveError(
            f"Unable to publish the recovered TAR. {detail or ''}".rstrip()
        ) from None
    return integrity


def _start_recovery(
    pipeline: "_Pipeline",
    key_fd: int,
    ciphertext: int | BinaryIO,
    output: int | BinaryIO,
) -> tuple[subprocess.Popen[bytes], subprocess.Popen[bytes]]:
    age = pipeline.start(
        "age decryption",
        [_tool("age"), "--decrypt", "--identity", str(_fd_path(key_fd)), "--", "-"],
        stdin=ciphertext,
        stdout=subprocess.PIPE,
        pass_fds=(key_fd,),
    )
    with cast(BinaryIO, age.stdout) as compressed:
        zstd = pipeline.start(
            "Zstandard decompression",
            [_tool("zstd"), "-q", "-M128MB", "--decompress", "--stdout", "-"],
            stdin=compressed,
            stdout=output,
        )
    return age, zstd


def _recover_stream(
    ciphertext: Iterator[bytes],
    target: BinaryIO,
    identity_file: str | os.PathLike[str],
    expected: ArchiveIntegrity,
    job: StorageJob,
    cancelled: Callable[[], bool] | None,
) -> None:
    """Decode provider chunks into private staging without an assembled ciphertext file."""
    with (
        _input_file(identity_file, "recovery identity") as key,
        closing(
            _decoded_tar(
                ciphertext, key.fileno(), expected, job.policy.buffer_size, cancelled
            )
        ) as blocks,
    ):
        for block in blocks:
            job.write(target, block)


def _decoded_tar(
    ciphertext: Iterator[bytes],
    key_fd: int,
    expected: ArchiveIntegrity,
    buffer_size: int,
    cancelled: Callable[[], bool] | None,
) -> Generator[bytes, None, None]:
    """Yield provisional TAR bytes and verify the pipeline when consumed to EOF."""
    with ExitStack() as children:
        pipeline = _Pipeline(children, cancelled)
        age, zstd = _start_recovery(pipeline, key_fd, subprocess.PIPE, subprocess.PIPE)
        intake = cast(BinaryIO, age.stdin)
        outlet = cast(BinaryIO, zstd.stdout)
        size = 0
        digest = hashlib.sha256()
        pending = memoryview(b"")
        with selectors.DefaultSelector() as pipes:
            pipes.register(intake, selectors.EVENT_WRITE)
            pipes.register(outlet, selectors.EVENT_READ)
            os.set_blocking(intake.fileno(), False)
            while pipes.get_map():
                pipeline.check()
                for ready, events in pipes.select(_CANCELLATION_INTERVAL):
                    if events & selectors.EVENT_READ:
                        data = os.read(ready.fd, buffer_size)
                        if not data:
                            pipes.unregister(outlet)
                            continue
                        size += len(data)
                        if size > expected.size_bytes:
                            raise ArchiveError(
                                "The recovered TAR exceeds its protected size."
                            )
                        digest.update(data)
                        yield data
                    else:
                        if not pending:
                            chunk = next(ciphertext, None)
                            if chunk is None:
                                pipes.unregister(intake)
                                intake.close()
                                continue
                            pending = memoryview(chunk)
                        try:
                            pending = pending[os.write(ready.fd, pending) :]
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            pipeline.check()
                            raise ArchiveError(
                                "The decryption pipe closed before ciphertext completed."
                            ) from None
        pipeline.wait()
        if size != expected.size_bytes or digest.hexdigest() != expected.sha256:
            raise ArchiveError(
                "The recovered TAR differs from its protected size or SHA-256."
            )


@contextmanager
def _input_file(path: str | os.PathLike[str], label: str) -> Iterator[BinaryIO]:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except (OSError, ValueError):
        raise ArchiveError(f"Unable to open the {label}.") from None
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ArchiveError(f"The {label} must be a regular file.")
        yield stream


def _tool(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        raise ArchiveError(f"The {name} command is required.")
    return os.path.abspath(path)


class _Pipeline:
    def __init__(
        self, children: ExitStack, cancelled: Callable[[], bool] | None
    ) -> None:
        self._children = children
        self._cancelled = cancelled
        self._stages: list[tuple[str, subprocess.Popen[bytes]]] = []

    def start(
        self,
        name: str,
        command: list[str],
        *,
        stdin: int | BinaryIO = subprocess.DEVNULL,
        stdout: int | BinaryIO,
        stderr: int = subprocess.DEVNULL,
        cwd: Path | None = None,
        pass_fds: tuple[int, ...] = (),
    ) -> subprocess.Popen[bytes]:
        self.check()
        try:
            # No child diagnostics are logged. An empty PATH also disables age plugins.
            child = subprocess.Popen(  # nosec B603
                command,
                stdin=stdin,
                stdout=stdout,
                stderr=stderr,
                cwd=cwd,
                pass_fds=pass_fds,
                env={"LC_ALL": "C.UTF-8", "PATH": ""},
                start_new_session=True,
                bufsize=0,
            )
        except OSError:
            raise ArchiveError(f"Unable to start {name}.") from None
        self._children.enter_context(child)
        self._children.callback(child.kill)
        self._stages.append((name, child))
        return child

    def check(self) -> None:
        _check_cancelled(self._cancelled)
        for name, child in self._stages:
            status = child.poll()
            if status is not None and status != 0:
                raise ArchiveError(f"{name} failed (exit status {status}).")

    def wait(self) -> None:
        for _, child in self._stages:
            while child.poll() is None:
                self.check()
                try:
                    child.wait(timeout=_CANCELLATION_INTERVAL)
                except subprocess.TimeoutExpired:
                    continue
        self.check()


class _TarRelay:
    """Read TAR for inspection while copying the same bytes to Zstandard."""

    def __init__(
        self,
        readable: selectors.BaseSelector,
        writable: selectors.BaseSelector,
        destination: int,
        pipeline: _Pipeline,
        buffer_size: int,
        sink: Callable[[bytes], None] | None,
    ) -> None:
        self._readable = readable
        self._writable = writable
        self._destination = destination
        self._pipeline = pipeline
        self._buffer_size = buffer_size
        self._sink = sink
        self._tar_streams = 2
        self._digest = hashlib.sha256()
        self._size = 0

    def register_ciphertext(self, output: int) -> None:
        # Encryption must drain even while TAR waits for space in the compression pipe.
        self._readable.register(output, selectors.EVENT_READ, "ciphertext")
        self._writable.register(output, selectors.EVENT_READ, "ciphertext")

    def read(self, size: int) -> bytes:
        while self._tar_streams:
            self._pipeline.check()
            for key, _ in self._readable.select(_CANCELLATION_INTERVAL):
                if key.data == "ciphertext":
                    if key.fd in self._readable.get_map():
                        self._drain_ciphertext(key.fd)
                    continue
                chunk = os.read(key.fd, size)
                if not chunk:
                    self._readable.unregister(key.fd)
                    self._tar_streams -= 1
                elif key.data == "warning":
                    raise ArchiveError("GNU TAR reported an incomplete capture.")
                else:
                    self._write(chunk)
                    self._digest.update(chunk)
                    self._size += len(chunk)
                    return chunk
        return b""

    def _write(self, chunk: bytes) -> None:
        remaining = memoryview(chunk)
        while remaining:
            self._pipeline.check()
            ready = self._writable.select(_CANCELLATION_INTERVAL)
            for key, _ in ready:
                if key.data == "ciphertext":
                    self._drain_ciphertext(key.fd)
            if not any(key.fd == self._destination for key, _ in ready):
                continue
            try:
                written = os.write(self._destination, remaining)
            except BlockingIOError:
                continue
            except BrokenPipeError:
                self._pipeline.check()
                raise ArchiveError(
                    "The compression pipe closed before TAR completed."
                ) from None
            remaining = remaining[written:]

    def _drain_ciphertext(self, fd: int) -> None:
        chunk = os.read(fd, self._buffer_size)
        if not chunk:
            self._readable.unregister(fd)
            self._writable.unregister(fd)
        elif self._sink is not None:
            self._sink(chunk)

    def finish(self) -> None:
        while self._writable.get_map():
            self._pipeline.check()
            for key, _ in self._writable.select(_CANCELLATION_INTERVAL):
                self._drain_ciphertext(key.fd)

    def integrity(self) -> ArchiveIntegrity:
        return ArchiveIntegrity(self._size, self._digest.hexdigest())


class _StreamingTarInfo(tarfile.TarInfo):
    @classmethod
    def fromtarfile(cls, archive: tarfile.TarFile) -> Self:
        try:
            return super().fromtarfile(archive)
        except tarfile.EOFHeaderError:  # type: ignore[attr-defined]
            if archive.fileobj.read(tarfile.BLOCKSIZE) != _TAR_END_BLOCK:
                raise ArchiveError(
                    "The second TAR end block is missing or incomplete."
                ) from None
            cast(_StreamingTarFile, archive).verified_end = True
            raise


class _StreamingTarFile(tarfile.TarFile):
    tarinfo = _StreamingTarInfo
    verified_end = False


def _audit_stream(
    stream: _TarRelay,
    expected_members: int,
    cancelled: Callable[[], bool] | None,
    buffer_size: int,
) -> ArchiveIntegrity:
    # The streaming TAR reader uses only read(size) on the relay.
    with _StreamingTarFile.open(
        fileobj=cast(BinaryIO, stream), mode="r|", bufsize=buffer_size
    ) as archive:
        count = _validate_member_headers(archive, cancelled)
        if not archive.verified_end:
            raise ArchiveError("The TAR end marker is missing or incomplete.")
        while padding := archive.fileobj.read(buffer_size):
            if padding.strip(b"\0"):
                raise ArchiveError("Unexpected data follows the TAR end marker.")
        _validate_member_count(count, expected_members)
    return stream.integrity()


def _file_integrity(
    stream: BinaryIO, cancelled: Callable[[], bool] | None
) -> ArchiveIntegrity:
    digest = hashlib.sha256()
    size = 0
    stream.seek(0)
    while chunk := stream.read(_CHUNK_SIZE):
        _check_cancelled(cancelled)
        digest.update(chunk)
        size += len(chunk)
    if not size:
        raise ArchiveError("The pipeline produced an empty archive.")
    return ArchiveIntegrity(size, digest.hexdigest())
