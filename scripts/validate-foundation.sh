#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

printf 'Python used: '
python3 --version

python3 -m unittest discover -s tests/unit -v
python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m telega_backup --check
PYTHONPATH=src python3 -m telega_backup --version
python3 scripts/validate_foundation.py

printf 'Foundation validation script: PASS\n'
