#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

python="${UV_PROJECT_ENVIRONMENT:-.venv}/bin/python"
if [[ ! -x "$python" ]]; then
    python=python3
fi

printf 'Python used: '
"$python" --version

"$python" -m unittest discover -s tests/unit -v
"$python" -m unittest discover -s tests -v
PYTHONPATH=src "$python" -m telega_backup --check
PYTHONPATH=src "$python" -m telega_backup --version
"$python" scripts/validate_foundation.py

printf 'Foundation validation script: PASS\n'
