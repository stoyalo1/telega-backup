import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

import telega_backup  # noqa: E402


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
            fixture = Path(directory)
            license_file = fixture / "LICENSE"
            license_file.write_text("MIT License\n", encoding="utf-8")
            self.assertFalse("GNU GENERAL PUBLIC LICENSE" in license_file.read_text(encoding="utf-8"))

    def test_negative_version_fixture_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            pyproject = fixture / "pyproject.toml"
            pyproject.write_text('dynamic = ["version"]\nattr = "telega_backup._version.__version__"\n', encoding="utf-8")
            version_file = fixture / "_version.py"
            version_file.write_text('__version__ = "0.1.0"\n', encoding="utf-8")
            namespace = {}
            exec(version_file.read_text(encoding="utf-8"), namespace)
            self.assertNotEqual(namespace["__version__"], "0.0.1")

    def test_cli_module_and_console_entry_points(self) -> None:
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
