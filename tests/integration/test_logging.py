import io
import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

import pytest

from telega_backup.logging_setup import (
    LOG_FILENAME,
    LOGGER_NAME,
    LoggingSettings,
    configure_logging,
)
from telega_backup.redaction import Redactor

pytestmark = pytest.mark.usefixtures("reset_application_logging")


@pytest.mark.parametrize(
    ("level", "enabled"),
    [
        ("DEBUG", ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]),
        ("info", ["INFO", "WARNING", "ERROR", "CRITICAL"]),
        ("WARNING", ["WARNING", "ERROR", "CRITICAL"]),
        ("ERROR", ["ERROR", "CRITICAL"]),
        ("CRITICAL", ["CRITICAL"]),
    ],
)
def test_levels(level: str, enabled: list[str]) -> None:
    stream = io.StringIO()
    state = configure_logging(LoggingSettings(level=level), stream=stream)
    for name in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        state.logger.log(logging.getLevelNamesMapping()[name], "level probe")
    assert [line.split()[1] for line in stream.getvalue().splitlines()] == enabled


def test_defaults_and_reconfiguration_replace_handlers(tmp_path: Path) -> None:
    previous_stream = io.StringIO()
    defaults = LoggingSettings()
    assert (defaults.level, defaults.output_format) == ("INFO", "human")
    assert (defaults.max_bytes, defaults.backup_count) == (10 * 1024 * 1024, 5)
    first = configure_logging(defaults, stream=previous_stream)
    assert first.persistent_status == "disabled"
    current_stream = io.StringIO()
    settings = LoggingSettings(directory=tmp_path)
    for _ in range(2):
        state = configure_logging(settings, stream=current_stream)
    state.logger.info("Single record.")
    assert len(state.logger.handlers) == 2
    assert current_stream.getvalue().count("Single record.") == 1
    assert not previous_stream.getvalue()
    assert (tmp_path / LOG_FILENAME).read_text().count("Single record.") == 1


@pytest.mark.parametrize("output_format", ["human", "json"])
def test_utc_format_and_context(output_format: str) -> None:
    stream = io.StringIO()
    state = configure_logging(
        LoggingSettings(output_format=output_format), stream=stream
    )
    state.logger.info(
        "Synthetic message\nSecond line",
        extra={"job_id": "job-1", "component": "worker"},
    )
    lines = stream.getvalue().splitlines()
    assert len(lines) == 1
    if output_format == "json":
        record = json.loads(lines[0])
        assert record["message"] == "Synthetic message\nSecond line"
        assert record["timestamp"].endswith("Z") and record["level"] == "INFO"
        assert record["job_id"] == "job-1" and record["component"] == "worker"
    else:
        timestamp, level, application, details = lines[0].split(" ", 3)
        assert (
            timestamp.endswith("Z")
            and level == "INFO"
            and application == "telega-backup"
        )
        assert (
            details == r"Synthetic message\nSecond line job_id=job-1 component=worker"
        )


def test_rotation_preserves_only_the_configured_number(tmp_path: Path) -> None:
    state = configure_logging(
        LoggingSettings(directory=tmp_path, max_bytes=104, backup_count=2),
        stream=io.StringIO(),
    )
    for index in range(8):
        state.logger.info("Synthetic record %d with enough text to rotate.", index)
    assert {path.name for path in tmp_path.iterdir()} == {
        LOG_FILENAME,
        f"{LOG_FILENAME}.1",
        f"{LOG_FILENAME}.2",
    }
    assert "Synthetic record 7" in (tmp_path / LOG_FILENAME).read_text()
    assert "Synthetic record 6" in (tmp_path / f"{LOG_FILENAME}.1").read_text()
    assert "Synthetic record 5" in (tmp_path / f"{LOG_FILENAME}.2").read_text()


@pytest.mark.parametrize("output_format", ["human", "json"])
def test_all_sinks_redact_formatting_context_and_exceptions(
    tmp_path: Path, synthetic_sensitive_values: dict[str, str], output_format: str
) -> None:
    values = synthetic_sensitive_values
    redactor = Redactor()
    redactor.register(values["registered"])
    stream = io.StringIO()
    state = configure_logging(
        LoggingSettings(directory=tmp_path, output_format=output_format),
        stream=stream,
        redactor=redactor,
    )
    logging.getLogger(f"{LOGGER_NAME}.worker").info("telegram %s", values["telegram"])
    state.logger.info("DB_PASSWORD=%s", values["password"])
    state.logger.info("payload %s", json.dumps({"api_key": values["api"]}))
    state.logger.info("Encryption key=%s", values["private_key"])
    try:
        raise RuntimeError(f"Authorization: Bearer {values['authorization']}")
    except RuntimeError:
        state.logger.exception("Worker error", extra={"job_id": values["registered"]})

    console = stream.getvalue()
    assert (tmp_path / LOG_FILENAME).read_text() == console
    for value in values.values():
        assert value not in console
    assert "synthetic-key-fixture" not in console
    assert console.count("[REDACTED]") >= len(values)
    assert "RuntimeError" in console and "Worker error" in console


def test_redaction_combines_overlapping_and_multiline_matches(
    synthetic_sensitive_values: dict[str, str],
) -> None:
    redactor = Redactor()
    private_key = synthetic_sensitive_values["private_key"]
    redactor.register("BEGIN")
    redactor.register("password=first line\nsecond line")
    text = f'key={private_key}\npassword=first line\nsecond line\npassword="secret\ncontinuation"'
    sanitized = redactor.redact(text)
    assert all(
        t not in sanitized
        for t in (
            "synthetic-key-fixture",
            "first line",
            "second line",
            "secret",
            "continuation",
        )
    )
    assert redactor.redact(r"""{"api_key": "escaped\"value", "result": "ok"}""") == (
        '{"api_key": "[REDACTED]", "result": "ok"}'
    )


def test_unavailable_log_directory_keeps_console_active(tmp_path: Path) -> None:
    directory = tmp_path / "fixture-file"
    directory.write_text("fixture", encoding="utf-8")
    stream = io.StringIO()
    state = configure_logging(LoggingSettings(directory=directory), stream=stream)
    state.logger.info("Console still active.")
    assert state.persistent_status == "unavailable"
    assert state.persistent_error == "FileExistsError"
    assert "Persistent logging is unavailable" in stream.getvalue()
    assert "Console still active." in stream.getvalue()
    assert str(directory) not in stream.getvalue()


def test_malformed_record_does_not_expose_the_original_arguments(
    tmp_path: Path, synthetic_sensitive_values: dict[str, str]
) -> None:
    secret = synthetic_sensitive_values["registered"]
    console = io.StringIO()
    state = configure_logging(
        LoggingSettings(directory=tmp_path, output_format="json"), stream=console
    )
    state.logger.info("Malformed %d", secret)
    record = json.loads(console.getvalue())
    assert record["level"] == "WARNING"
    assert record["message"] == "Telega Backup could not format a log record."
    assert secret not in console.getvalue()
    assert (tmp_path / LOG_FILENAME).read_text() == console.getvalue()


def test_runtime_rotation_failure_reports_once_without_raw_error_data(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    synthetic_sensitive_values: dict[str, str],
) -> None:
    value = synthetic_sensitive_values["password"]
    stream = io.StringIO()
    state = configure_logging(
        LoggingSettings(directory=tmp_path, max_bytes=100), stream=stream
    )
    state.logger.info("One short entry.")

    def fail_rotation(handler: RotatingFileHandler) -> None:
        raise OSError(value)

    monkeypatch.setattr(RotatingFileHandler, "doRollover", fail_rotation)
    state.logger.error("password=%s", value)
    state.logger.error("Follow-up console record.")
    assert (
        state.persistent_status == "unavailable" and state.persistent_error == "OSError"
    )
    assert stream.getvalue().count("Persistent logging is unavailable") == 1
    assert "Follow-up console record." in stream.getvalue()
    assert value not in stream.getvalue() + capsys.readouterr().err
