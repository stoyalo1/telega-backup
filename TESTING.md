# Testing

## Foundation validation

Run:

```sh
bash scripts/validate-foundation.sh
python3 -m unittest discover -s tests/unit -v
python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m telega_backup --check
PYTHONPATH=src python3 -m telega_backup --version
```

Validation checks required documents and directories, GPL-3.0-only licensing, version consistency, CLI entry points, package metadata, representative ignore rules, secret-material patterns and whitespace including untracked text files.

## Negative fixtures

Regression tests create temporary copies and demonstrate rejection of incorrect license and version values. Temporary files are removed after the test.

## Environment reporting

Every test report must state the Python version used. Python 3.12 and architecture compatibility may only be claimed after execution in those environments.
