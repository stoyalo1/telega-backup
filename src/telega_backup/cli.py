"""Command-line entry point for Telega Backup."""

import argparse
import os
from typing import Never

from . import __version__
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
    return parser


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
    elif args.check:
        print("Telega Backup foundation: ready")
    return 0
