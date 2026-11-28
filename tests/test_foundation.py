import os
import subprocess
import sys
import unittest


def source_environment() -> dict[str, str]:
    environment = os.environ.copy()
    environment["PYTHONPATH"] = os.path.abspath("src")
    return environment


class FoundationTests(unittest.TestCase):
    def test_package_import_and_version(self) -> None:
        sys.path.insert(0, os.path.abspath("src"))
        import telega_backup

        self.assertEqual(telega_backup.__version__, "0.0.1")

    def test_cli_help(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "telega_backup", "--help"],
            check=False,
            capture_output=True,
            text=True,
            env=source_environment(),
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("Portable backup foundation", result.stdout)

    def test_foundation_check(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "telega_backup", "--check"],
            check=False,
            capture_output=True,
            text=True,
            env=source_environment(),
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("foundation: ready", result.stdout)


if __name__ == "__main__":
    unittest.main()
