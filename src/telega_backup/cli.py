"""Command-line entry point for Telega Backup."""

import argparse
import json
import os
import signal
import sys
import threading
from types import FrameType
from typing import Never

from . import __version__
from .archive import ArchiveError, create_tar_archive
from .diagnostics import ApplicationDirectories, collect_diagnostics, render_diagnostics
from .encrypted_archive import (
    DEFAULT_COMPRESSION_LEVEL,
    DEFAULT_COMPRESSION_THREADS,
    create_encrypted_archive,
    decrypt_test_archive,
)
from .logging_setup import LoggingSettings, configure_logging
from .redaction import application_redactor


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        super().error(application_redactor.redact(message))


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="telega-backup",
        description="Portable backup foundation for Linux-hosted applications and data",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="run the foundation readiness check",
    )
    commands = parser.add_subparsers(dest="command")
    diagnostics = commands.add_parser(
        "diagnostics", help="show a sanitized application report"
    )
    formats = diagnostics.add_mutually_exclusive_group()
    formats.add_argument("--format", choices=("human", "json"), default="human")
    formats.add_argument("--json", action="store_const", const="json", dest="format")
    archive = commands.add_parser(
        "create-test-archive", help="create a private TAR of disposable local test data"
    )
    _capture_arguments(archive)
    encrypted = commands.add_parser(
        "create-encrypted-test-archive",
        help="encrypt a TAR of disposable synthetic data",
    )
    _capture_arguments(encrypted)
    encrypted.add_argument(
        "--recipient", action="append", required=True, metavar="AGE_PUBLIC_KEY"
    )
    encrypted.add_argument(
        "--compression-level", type=int, default=DEFAULT_COMPRESSION_LEVEL
    )
    encrypted.add_argument(
        "--compression-threads", type=int, default=DEFAULT_COMPRESSION_THREADS
    )
    verification = commands.add_parser(
        "verify-encrypted-test-archive",
        help="verify synthetic recovery into a private TAR",
    )
    verification.add_argument("--input", required=True, metavar="FILE.tar.zst.age")
    verification.add_argument("--identity-file", required=True, metavar="FILE")
    verification.add_argument("--output", required=True, metavar="FILE.tar")
    return parser


def _capture_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--source", required=True, metavar="DIRECTORY")
    parser.add_argument("--output", required=True, metavar="FILE")
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="exclude a source-relative path or * or ? pattern; repeat as needed",
    )


def _run_archive_command(args: argparse.Namespace) -> int:
    interrupted_by = 0

    def interrupt(signum: int, _frame: FrameType | None) -> None:
        nonlocal interrupted_by
        interrupted_by = interrupted_by or signum

    previous_handlers = {}
    try:
        if threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGINT, signal.SIGTERM):
                previous_handlers[signum] = signal.signal(signum, interrupt)

        def cancelled() -> bool:
            return bool(interrupted_by)

        if args.command == "create-encrypted-test-archive":
            result = create_encrypted_archive(
                args.source,
                args.output,
                recipients=args.recipient,
                compression_level=args.compression_level,
                compression_threads=args.compression_threads,
                exclusions=args.exclude,
                cancelled=cancelled,
            )
            record = {
                "archive_id": str(result.archive.archive_id),
                **result.ciphertext.to_dict(),
            }
        elif args.command == "verify-encrypted-test-archive":
            recovered = decrypt_test_archive(
                args.input,
                args.output,
                identity_file=args.identity_file,
                cancelled=cancelled,
            )
            record = recovered.to_dict()
        else:
            integrity = create_tar_archive(
                args.source,
                args.output,
                exclusions=args.exclude,
                cancelled=cancelled,
            )
            record = integrity.to_dict()
    except ArchiveError as error:
        print(application_redactor.redact(str(error)), file=sys.stderr)
        return 128 + interrupted_by if interrupted_by else 1
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
    print(json.dumps(record))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "diagnostics":
        try:
            settings = LoggingSettings.from_environment(os.environ)
        except ValueError as error:
            parser.error(str(error))
        state = configure_logging(settings)
        state.logger.debug(
            "Collecting application diagnostics.", extra={"component": "diagnostics"}
        )
        report = collect_diagnostics(
            ApplicationDirectories.from_environment(os.environ), state
        )
        print(render_diagnostics(report, args.format))
    elif args.command in (
        "create-test-archive",
        "create-encrypted-test-archive",
        "verify-encrypted-test-archive",
    ):
        return _run_archive_command(args)
    elif args.check:
        print("Telega Backup foundation: ready")
    return 0
