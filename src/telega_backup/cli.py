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
    archive.add_argument("--source", required=True, metavar="DIRECTORY")
    archive.add_argument("--output", required=True, metavar="FILE")
    archive.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="exclude a source-relative path or * or ? pattern; repeat as needed",
    )
    return parser


def _create_test_archive(args: argparse.Namespace) -> int:
    interrupted_by = 0

    def interrupt(signum: int, _frame: FrameType | None) -> None:
        nonlocal interrupted_by
        interrupted_by = interrupted_by or signum

    previous_handlers = {}
    try:
        if threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGINT, signal.SIGTERM):
                previous_handlers[signum] = signal.signal(signum, interrupt)
        integrity = create_tar_archive(
            args.source,
            args.output,
            exclusions=args.exclude,
            cancelled=lambda: bool(interrupted_by),
        )
    except ArchiveError as error:
        print(application_redactor.redact(str(error)), file=sys.stderr)
        return 128 + interrupted_by if interrupted_by else 1
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
    print(json.dumps(integrity.to_dict()))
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
    elif args.command == "create-test-archive":
        return _create_test_archive(args)
    elif args.check:
        print("Telega Backup foundation: ready")
    return 0
