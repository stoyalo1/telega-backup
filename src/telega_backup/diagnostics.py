"""Collect and render application diagnostics without disclosing local paths."""

from __future__ import annotations

import json
import os
import platform
import shutil
import stat
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, TypedDict

from . import __version__
from .logging_setup import LoggingState, RecentLogEntry, recent_log_entries

_STARTED_AT = time.monotonic()


@dataclass(frozen=True)
class ApplicationDirectories:
    config: Path
    data: Path
    staging: Path

    @classmethod
    def from_environment(cls, environment: Mapping[str, str]) -> ApplicationDirectories:
        config = Path(environment.get("TELEGA_BACKUP_CONFIG") or "config/config.yaml")
        return cls(
            config=config.parent,
            data=Path(environment.get("TELEGA_BACKUP_DATA_DIR") or "data"),
            staging=Path(environment.get("TELEGA_BACKUP_TEMP_DIR") or "staging"),
        )


class DirectoryReport(TypedDict):
    status: Literal["available", "missing", "unavailable", "not_directory"]
    mode: str | None
    readable: bool
    writable: bool
    searchable: bool
    free_bytes: int | None


class LoggingReport(TypedDict):
    level: str
    format: str
    console: Literal["active"]
    persistent: Literal["disabled", "active", "unavailable"]
    persistent_error: str | None
    rotation_bytes: int
    rotated_files: int


class DiagnosticsReport(TypedDict):
    application_version: str
    python_version: str
    operating_system: str
    architecture: str
    uptime_seconds: float
    directories: dict[str, DirectoryReport]
    logging: LoggingReport
    recent_logs: list[RecentLogEntry]


def _directory_report(path: Path) -> DirectoryReport:
    report: DirectoryReport = {
        "status": "unavailable",
        "mode": None,
        "readable": False,
        "writable": False,
        "searchable": False,
        "free_bytes": None,
    }
    try:
        mode = path.stat().st_mode
    except FileNotFoundError:
        report["status"] = "missing"
        return report
    except (OSError, ValueError):
        return report
    if not stat.S_ISDIR(mode):
        report["status"] = "not_directory"
        return report
    report["status"] = "available"
    report["mode"] = f"{stat.S_IMODE(mode):04o}"
    report["readable"] = os.access(path, os.R_OK)
    report["writable"] = os.access(path, os.W_OK)
    report["searchable"] = os.access(path, os.X_OK)
    try:
        report["free_bytes"] = shutil.disk_usage(path).free
    except OSError:
        pass
    return report


def collect_diagnostics(
    directories: ApplicationDirectories, logging_state: LoggingState
) -> DiagnosticsReport:
    """Return a report that a CLI or future dashboard can render."""
    settings = logging_state.settings
    locations = {
        "config": directories.config,
        "data": directories.data,
        "staging": directories.staging,
    }
    if settings.directory is not None:
        locations["logs"] = settings.directory
    return {
        "application_version": __version__,
        "python_version": platform.python_version(),
        "operating_system": platform.system(),
        "architecture": platform.machine(),
        "uptime_seconds": round(time.monotonic() - _STARTED_AT, 3),
        "directories": {
            role: _directory_report(path) for role, path in locations.items()
        },
        "logging": {
            "level": settings.level,
            "format": settings.output_format,
            "console": "active",
            "persistent": logging_state.persistent_status,
            "persistent_error": logging_state.persistent_error,
            "rotation_bytes": settings.max_bytes,
            "rotated_files": settings.backup_count,
        },
        "recent_logs": recent_log_entries(settings.directory),
    }


def render_diagnostics(report: DiagnosticsReport, output_format: str = "human") -> str:
    if output_format == "json":
        return json.dumps(report, indent=2)
    log = report["logging"]
    lines = [
        "Telega Backup diagnostics",
        f"Application version {report['application_version']}",
        f"Python {report['python_version']}",
        f"Platform {report['operating_system']} / {report['architecture']}",
        f"Process uptime {report['uptime_seconds']:.3f} s",
        "",
        "Directories",
    ]
    for role, directory in report["directories"].items():
        mode = directory["mode"] or "-"
        free = directory["free_bytes"]
        storage = (
            f"{free:,} bytes free" if free is not None else "free space unavailable"
        )
        permissions = "".join(
            (
                "r" if directory["readable"] else "-",
                "w" if directory["writable"] else "-",
                "x" if directory["searchable"] else "-",
            )
        )
        lines.append(
            f"  {role} {directory['status'].replace('_', ' ')}, mode {mode}, "
            f"access {permissions}, {storage}"
        )
    lines.extend(
        (
            "",
            f"Logging {log['level']} / {log['format']}",
            f"  Console {log['console']}",
            f"  Persistent logging {log['persistent']}",
            f"  Rotation {log['rotation_bytes']:,} bytes, {log['rotated_files']} files",
        )
    )
    if log["persistent_error"]:
        lines.append(f"  Persistent logging error {log['persistent_error']}")
    lines.extend(("", "Recent log entries"))
    lines.extend(
        f"  {entry['timestamp']} {entry['level']}" for entry in report["recent_logs"]
    )
    if not report["recent_logs"]:
        lines.append("  None available")
    return "\n".join(lines)
