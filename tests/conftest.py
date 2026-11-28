"""Reusable disposable fixtures for foundation and future archive tests."""

import logging
from collections.abc import Iterator
from pathlib import Path

import pytest

from telega_backup.logging_setup import LOGGER_NAME


@pytest.fixture
def synthetic_source(tmp_path: Path) -> Path:
    source = tmp_path / "source"
    nested = source / "nested" / "subdirectory"
    nested.mkdir(parents=True)
    (nested / "example.txt").write_text("Synthetic source text.\n", encoding="utf-8")
    (source / "empty.txt").touch()
    (source / "empty-directory").mkdir()
    (source / "binary.bin").write_bytes(b"\x00\xff\x10\x80")
    (source / "résumé.txt").write_text("Synthetic Unicode text.\n", encoding="utf-8")
    (source / "permissions.txt").write_text(
        "Synthetic permissions.\n", encoding="utf-8"
    )
    (source / "permissions.txt").chmod(0o640)
    (source / "relative-link").symlink_to(Path("nested/subdirectory/example.txt"))
    return source


@pytest.fixture
def synthetic_sensitive_values() -> dict[str, str]:
    private_key_label = "PRIVATE " + "KEY"
    return {
        "telegram": f"{'0' * 9}:A{'a' * 34}",
        "password": "fixture password with spaces",
        "authorization": "fixture-authorization-value",
        "api": "fixture-api-value",
        "private_key": (
            f"-----BEGIN {private_key_label}-----\n"
            "synthetic-key-fixture\n"
            f"-----END {private_key_label}-----"
        ),
        "registered": "fixture-value-registered-by-the-application",
    }


@pytest.fixture
def reset_application_logging() -> Iterator[None]:
    logger = logging.getLogger(LOGGER_NAME)
    level, propagate = logger.level, logger.propagate
    yield
    for handler in tuple(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    logger.setLevel(level)
    logger.propagate = propagate
