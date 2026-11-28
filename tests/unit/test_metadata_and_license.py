import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

import telega_backup  # noqa: E402
from scripts import validate_foundation  # noqa: E402


class FoundationMetadataTests(unittest.TestCase):
    def test_authoritative_version(self) -> None:
        self.assertEqual(telega_backup.__version__, "0.0.1")

    def test_pyproject_metadata(self) -> None:
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('license = "GPL-3.0-only"', text)
        self.assertIn('attr = "telega_backup._version.__version__"', text)

    def test_license_is_gpl(self) -> None:
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("GNU GENERAL PUBLIC LICENSE", text)
        self.assertIn("Version 3, 29 June 2007", text)
        self.assertIn("END OF TERMS AND CONDITIONS", text)
        self.assertNotIn("MIT License", text)

    def test_negative_license_fixture_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            license_file = Path(directory) / "LICENSE"
            license_file.write_text("MIT License\n", encoding="utf-8")
            self.assertIn(
                "LICENSE identifies project as MIT licensed",
                validate_foundation.validate_license(license_file),
            )

    def test_negative_version_fixture_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            shutil.copyfile(ROOT / "pyproject.toml", fixture / "pyproject.toml")
            version_file = fixture / "src" / "telega_backup" / "_version.py"
            version_file.parent.mkdir(parents=True)
            version_file.write_text('__version__ = "0.1.0"\n', encoding="utf-8")
            self.assertEqual(
                validate_foundation.validate_version(fixture),
                ["Authoritative version is '0.1.0'; expected 0.0.1"],
            )

    def test_validator_rejects_untracked_safeguard_violations(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            package = "src/telega_backup"
            for relative in validate_foundation.REQUIRED_ROOT_FILES:
                target = fixture / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / relative, target)
            for relative in validate_foundation.REQUIRED_DIRECTORIES:
                if relative != package:
                    (fixture / relative).mkdir(parents=True, exist_ok=True)
            (fixture / "src").mkdir(exist_ok=True)
            (fixture / package).symlink_to(ROOT / package, target_is_directory=True)
            script = fixture / "scripts" / "validate_foundation.py"
            shutil.copyfile(ROOT / "scripts" / script.name, script)

            (fixture / ".python-version").unlink()
            ignore = fixture / ".gitignore"
            ignore.write_text(
                ignore.read_text(encoding="utf-8").replace("\n*.pem\n", "\n# *.pem\n"),
                encoding="utf-8",
            )
            token = f"{'0' * 9}:{'A' * 35}"
            invalid_text = f"synthetic value = {token} \nmissing newline"
            (fixture / "untracked.txt").write_text(invalid_text, encoding="utf-8")
            for directory in ("docs/reports/M00", "docs/specifications/M00"):
                record = fixture / directory / "local-record.md"
                record.parent.mkdir(parents=True)
                record.write_text(invalid_text, encoding="utf-8")

            result = subprocess.run(
                [sys.executable, str(script)],
                cwd=fixture,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            for diagnostic in (
                "Missing required root file: .python-version",
                ".gitignore missing representative rule: *.pem",
                "Possible Telegram bot token in untracked.txt",
                "Trailing whitespace: untracked.txt:1",
                "Missing final newline: untracked.txt",
            ):
                self.assertIn(diagnostic, result.stdout)
            self.assertNotIn("local-record.md", result.stdout + result.stderr)
            self.assertNotIn(token, result.stdout + result.stderr)

    def test_validator_rejects_broken_installed_console(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            python = Path(directory) / "python"
            python.symlink_to(sys.executable)
            console = python.with_name("telega-backup")
            console.write_text(
                '#!/bin/sh\nif [ "$1" = "--version" ]; then\n'
                "    printf '%s\\n' 'telega-backup 0.0.1'\n    exit 0\nfi\n"
                "printf '%s\\n' 'fixture console failure' >&2\nexit 7\n",
                encoding="utf-8",
            )
            console.chmod(0o700)
            with patch.object(sys, "executable", str(python)):
                self.assertEqual(
                    validate_foundation.validate_cli(ROOT),
                    [
                        "Installed console entry point --check failed (exit 7): "
                        "fixture console failure"
                    ],
                )

    def test_cli_module_version(self) -> None:
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(ROOT / "src")
        module_result = subprocess.run(
            [sys.executable, "-m", "telega_backup", "--version"],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(module_result.returncode, 0)
        self.assertIn("0.0.1", module_result.stdout)


if __name__ == "__main__":
    unittest.main()
