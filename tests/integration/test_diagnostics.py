import io
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from telega_backup.cli import main
from telega_backup.logging_setup import (
    LOG_FILENAME,
    LoggingSettings,
    configure_logging,
    recent_log_entries,
)

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.usefixtures("reset_application_logging")


@pytest.fixture
def diagnostic_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    for name in (
        "TELEGA_BACKUP_CONFIG",
        "TELEGA_BACKUP_DATA_DIR",
        "TELEGA_BACKUP_TEMP_DIR",
        "TELEGA_BACKUP_LOG_DIR",
        "TELEGA_BACKUP_LOG_LEVEL",
        "TELEGA_BACKUP_LOG_FORMAT",
    ):
        monkeypatch.delenv(name, raising=False)


def test_human_diagnostics_use_safe_defaults(
    diagnostic_environment: None, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["diagnostics"]) == 0
    output = capsys.readouterr()
    assert "Telega Backup diagnostics" in output.out
    assert "Application version 0.0.1" in output.out
    assert "Persistent logging disabled" in output.out
    assert "config missing" in output.out
    assert not output.err


@pytest.mark.parametrize("log_format", ["human", "json"])
def test_diagnostics_show_directory_status_and_only_safe_log_metadata(
    diagnostic_environment: None,
    tmp_path: Path,
    synthetic_source: Path,
    synthetic_sensitive_values: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    log_format: str,
) -> None:
    config = tmp_path / "private-config-location"
    config.mkdir()
    config.chmod(0o750)
    logs = tmp_path / "private-log-location"
    private_details = [
        str(config),
        str(synthetic_source),
        str(logs),
        "fixture-private-hostname",
        ".".join(("192", "168", "5", "23")),
        "SYNTHETIC_ENVIRONMENT_DUMP",
        (synthetic_source / "permissions.txt").read_text().strip(),
        synthetic_sensitive_values["telegram"],
    ]
    state = configure_logging(
        LoggingSettings(directory=logs, output_format=log_format),
        stream=io.StringIO(),
    )
    state.logger.warning("Synthetic diagnostic probe %s", " ".join(private_details))
    for name, value in (
        ("TELEGA_BACKUP_CONFIG", str(config / "config.yaml")),
        ("TELEGA_BACKUP_DATA_DIR", str(synthetic_source)),
        ("TELEGA_BACKUP_TEMP_DIR", str(synthetic_source / "binary.bin")),
        ("TELEGA_BACKUP_LOG_DIR", str(logs)),
        ("TELEGA_BACKUP_LOG_FORMAT", log_format),
        ("FIXTURE_PRIVATE_ENV", "unreported-environment-value"),
    ):
        monkeypatch.setenv(name, value)

    assert main(["diagnostics", "--format", "json"]) == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["application_version"] == "0.0.1"
    assert (
        report["python_version"]
        and report["operating_system"]
        and report["architecture"]
    )
    assert report["uptime_seconds"] >= 0
    assert report["directories"]["config"]["mode"] == "0750"
    assert report["directories"]["data"]["writable"] is True
    assert report["directories"]["data"]["free_bytes"] >= 0
    assert report["directories"]["staging"]["status"] == "not_directory"
    assert report["logging"]["persistent"] == "active"
    assert report["logging"]["format"] == log_format
    (entry,) = report["recent_logs"]
    assert set(entry) == {"timestamp", "level"} and entry["level"] == "WARNING"
    assert re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", entry["timestamp"]
    )
    for detail in (*private_details, "unreported-environment-value"):
        assert detail not in captured.out
    assert not captured.err


@pytest.mark.parametrize("alias", ["symlink", "hardlink"])
def test_diagnostics_rejects_log_paths_aliasing_other_files(
    diagnostic_environment: None,
    tmp_path: Path,
    synthetic_source: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    alias: str,
) -> None:
    target = synthetic_source / "permissions.txt"
    target.chmod(0o600)
    original = target.read_bytes()
    logs = tmp_path / "logs"
    logs.mkdir()
    link = logs / LOG_FILENAME
    if alias == "symlink":
        link.symlink_to(target)
    else:
        os.link(target, link)
    monkeypatch.setenv("TELEGA_BACKUP_LOG_DIR", str(logs))
    monkeypatch.setenv("TELEGA_BACKUP_LOG_LEVEL", "DEBUG")
    assert main(["diagnostics", "--json"]) == 0
    output = capsys.readouterr()
    report = json.loads(output.out)
    assert report["logging"]["persistent"] == "unavailable"
    assert report["recent_logs"] == []
    assert "Persistent logging is unavailable" in output.err
    assert str(target) not in output.out + output.err
    assert original.decode().strip() not in output.out + output.err
    assert target.read_bytes() == original


def test_recent_logs_are_bounded_and_ignore_unrecognized_or_partial_records(
    tmp_path: Path,
) -> None:
    state = configure_logging(LoggingSettings(directory=tmp_path), stream=io.StringIO())
    for index in range(14):
        state.logger.info("Synthetic event %d", index)
    state.logger.warning("Latest event")
    with (tmp_path / LOG_FILENAME).open("ab") as log:
        log.write(b'{"application":"other","message":"synthetic file body"}\n')
        log.write(b"2026-01-02T03:04:05.000Z ERROR telega-backup incomplete")
    entries = recent_log_entries(tmp_path)
    assert [entry["level"] for entry in entries] == ["INFO"] * 9 + ["WARNING"]


@pytest.mark.parametrize(
    ("option", "expected"),
    [
        ("--version", "telega-backup 0.0.1"),
        ("--check", "Telega Backup foundation: ready"),
    ],
)
def test_existing_cli_flags_keep_exact_output_without_starting_logging(
    tmp_path: Path, option: str, expected: str
) -> None:
    logs = tmp_path / "unused-logs"
    result = subprocess.run(
        [sys.executable, "-m", "telega_backup", option],
        cwd=ROOT,
        env={"PYTHONPATH": str(ROOT / "src"), "TELEGA_BACKUP_LOG_DIR": str(logs)},
        text=True,
        capture_output=True,
        check=False,
        timeout=5,
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, expected + "\n", "")
    assert not logs.exists()


def test_invalid_logging_setting_has_a_safe_cli_error(
    diagnostic_environment: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    synthetic_sensitive_values: dict[str, str],
) -> None:
    value = synthetic_sensitive_values["password"]
    monkeypatch.setenv("TELEGA_BACKUP_LOG_LEVEL", value)
    with pytest.raises(SystemExit, match="2"):
        main(["diagnostics", "--json"])
    output = capsys.readouterr()
    assert "Log level must be one of" in output.err
    assert value not in output.out + output.err


def test_unrecognized_credential_argument_is_redacted_by_cli(
    capsys: pytest.CaptureFixture[str],
    synthetic_sensitive_values: dict[str, str],
) -> None:
    value = synthetic_sensitive_values["api"]
    with pytest.raises(SystemExit, match="2"):
        main(["diagnostics", f"--api-key={value}"])
    output = capsys.readouterr()
    assert "--api-key=[REDACTED]" in output.err
    assert value not in output.out + output.err


def test_synthetic_source_fixture(synthetic_source: Path) -> None:
    nested = synthetic_source / "nested" / "subdirectory" / "example.txt"
    assert nested.read_text(encoding="utf-8") == "Synthetic source text.\n"
    assert (synthetic_source / "empty.txt").read_bytes() == b""
    assert list((synthetic_source / "empty-directory").iterdir()) == []
    assert (synthetic_source / "binary.bin").read_bytes() == b"\x00\xff\x10\x80"
    assert (synthetic_source / "résumé.txt").is_file()
    assert stat.S_IMODE((synthetic_source / "permissions.txt").stat().st_mode) == 0o640
    assert (synthetic_source / "relative-link").is_symlink()
    assert (synthetic_source / "relative-link").resolve() == nested
