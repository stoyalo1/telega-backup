#!/usr/bin/env python3
"""Foundation validation for Telega Backup."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_VERSION = "0.0.1"
LOCAL_RECORD_DIRECTORIES = ("docs/reports", "docs/specifications")
REQUIRED_ROOT_FILES = (
    "AGENTS.md",
    "README.md",
    "LICENSE",
    "PROJECT_STATUS.md",
    "REQUIREMENTS.md",
    "ROADMAP.md",
    "DECISIONS.md",
    "TESTING.md",
    "SECURITY.md",
    "BUGS.md",
    "CHANGELOG.md",
    "pyproject.toml",
    "uv.lock",
    ".python-version",
    ".pre-commit-config.yaml",
    "docs/development.md",
    ".gitignore",
    ".editorconfig",
)
REQUIRED_DIRECTORIES = (
    "src/telega_backup",
    "frontend",
    "config",
    "docs",
    "scripts",
    "tests/unit",
    "tests/integration",
    "tests/recovery",
    ".github/workflows",
)


def validate_license(path: Path) -> list[str]:
    errors: list[str] = []
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    required = (
        "GNU GENERAL PUBLIC LICENSE",
        "Version 3, 29 June 2007",
        "END OF TERMS AND CONDITIONS",
        "<https://www.gnu.org/licenses/>",
    )
    for marker in required:
        if marker not in text:
            errors.append(f"LICENSE missing GPL marker: {marker}")
    if re.search(r"MIT License|license\s*=\s*\{?[^\n]*MIT", text, re.I):
        errors.append("LICENSE identifies project as MIT licensed")
    return errors


def validate_version(root: Path) -> list[str]:
    errors: list[str] = []
    try:
        data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"Unable to parse pyproject.toml: {exc}"]
    project = data.get("project", {})
    if project.get("license") != "GPL-3.0-only":
        errors.append("pyproject.toml license must be GPL-3.0-only")
    if "version" in project:
        errors.append("pyproject.toml should use one authoritative dynamic version")
    dynamic = (
        data.get("tool", {}).get("setuptools", {}).get("dynamic", {}).get("version", {})
    )
    if dynamic.get("attr") != "telega_backup._version.__version__":
        errors.append(
            "setuptools dynamic version is not tied to telega_backup._version.__version__"
        )

    namespace: dict[str, str] = {}
    version_file = root / "src" / "telega_backup" / "_version.py"
    if not version_file.exists():
        errors.append("Missing authoritative version module")
    else:
        try:
            exec(version_file.read_text(encoding="utf-8"), namespace)
        except Exception as exc:
            errors.append(f"Unable to read authoritative version: {exc}")
    found = namespace.get("__version__")
    if found != EXPECTED_VERSION:
        errors.append(
            f"Authoritative version is {found!r}; expected {EXPECTED_VERSION}"
        )
    return errors


def project_text_files(root: Path) -> list[Path]:
    excluded = {
        ".git",
        "venv",
        "__pycache__",
        "build",
        "dist",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
    }
    local_records = {root / relative for relative in LOCAL_RECORD_DIRECTORIES}
    files: list[Path] = []
    for directory, directories, filenames in root.walk():
        directories[:] = [
            name
            for name in directories
            if name not in excluded
            and not name.startswith(".venv")
            and not name.endswith(".egg-info")
            and directory / name not in local_records
        ]
        for name in filenames:
            if "completion-report" in name:
                continue
            path = directory / name
            if path.is_symlink() or not path.is_file():
                continue
            try:
                path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            files.append(path)
    return files


def validate_structure(root: Path) -> list[str]:
    errors: list[str] = []
    for relative in REQUIRED_ROOT_FILES:
        if not (root / relative).is_file():
            errors.append(f"Missing required root file: {relative}")
    for relative in REQUIRED_DIRECTORIES:
        if not (root / relative).is_dir():
            errors.append(f"Missing required directory: {relative}")
    return errors


def validate_ignore(root: Path) -> list[str]:
    ignore_file = root / ".gitignore"
    rules = (
        ignore_file.read_text(encoding="utf-8").splitlines()
        if ignore_file.is_file()
        else []
    )
    required = (
        ".env",
        "*.pem",
        "*.key",
        "secrets/",
        ".venv/",
        ".venv.*",
        ".venv*/",
        ".vscode/",
        *(f"/{relative}/" for relative in LOCAL_RECORD_DIRECTORIES),
        "/*-completion-report.md",
        "/docs/*-completion-report.md",
    )
    return [
        f".gitignore missing representative rule: {rule}"
        for rule in required
        if rule not in rules
    ]


def validate_secrets(root: Path) -> list[str]:
    patterns = (
        (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "private key material"),
        (
            r"(?<![A-Za-z0-9_])[0-9]{7,12}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])",
            "Telegram bot token",
        ),
        (r"AKIA[0-9A-Z]{16}", "AWS access key"),
        (r"/home/[A-Za-z0-9._-]+/", "absolute home-directory path"),
        (
            r"(?<![0-9])(?:10\.(?:[0-9]{1,3}\.){2}[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|172\.(?:1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3})(?![0-9])",
            "private IP address",
        ),
    )
    errors: list[str] = []
    for path in project_text_files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for pattern, description in patterns:
            if re.search(pattern, text):
                errors.append(f"Possible {description} in {path.relative_to(root)}")
    return errors


def validate_whitespace(root: Path) -> list[str]:
    errors: list[str] = []
    for path in project_text_files(root):
        relative = path.relative_to(root)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for line_number, line in enumerate(text.splitlines(), start=1):
            if line.rstrip(" \t") != line:
                errors.append(f"Trailing whitespace: {relative}:{line_number}")
        if text and not text.endswith("\n"):
            errors.append(f"Missing final newline: {relative}")
    return errors


def validate_cli(root: Path) -> list[str]:
    errors: list[str] = []
    module_environment = os.environ.copy()
    module_environment["PYTHONPATH"] = str(root / "src")
    commands = [
        ("CLI module", [sys.executable, "-m", "telega_backup"], module_environment)
    ]
    console = Path(sys.executable).with_name("telega-backup")
    if console.is_file():
        console_environment = os.environ.copy()
        console_environment.pop("PYTHONPATH", None)
        commands.append(
            ("Installed console entry point", [str(console)], console_environment)
        )
    else:
        print(
            "INFO: telega-backup console entry point is not installed beside the selected Python."
        )

    checks = (
        ("--version", f"telega-backup {EXPECTED_VERSION}"),
        ("--check", "Telega Backup foundation: ready"),
    )
    for label, command, environment in commands:
        for argument, expected in checks:
            try:
                result = subprocess.run(
                    [*command, argument],
                    cwd=root,
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                errors.append(f"{label} {argument} could not run: {exc}")
                continue
            if result.returncode != 0:
                errors.append(
                    f"{label} {argument} failed (exit {result.returncode}): "
                    f"{result.stderr.strip()}"
                )
            elif result.stdout.strip() != expected:
                errors.append(
                    f"{label} {argument} returned {result.stdout.strip()!r}; expected {expected!r}"
                )
    return errors


def main() -> int:
    checks = (
        validate_structure(ROOT),
        validate_license(ROOT / "LICENSE"),
        validate_version(ROOT),
        validate_ignore(ROOT),
        validate_secrets(ROOT),
        validate_whitespace(ROOT),
        validate_cli(ROOT),
    )
    errors = [error for check in checks for error in check]

    print(f"Python used: {sys.version.split()[0]}")
    if errors:
        print("Foundation validation: FAIL")
        for error in errors:
            print(f"ERROR: {error}")
        return 1

    print("Foundation validation: PASS")
    print("License: GPL-3.0-only")
    print(f"Version: {EXPECTED_VERSION}")
    print("Required structure: PASS")
    print("CLI module entry point: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
