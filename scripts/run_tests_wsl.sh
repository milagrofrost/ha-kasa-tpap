#!/usr/bin/env bash
# Copy the repo into WSL and run the test suite against HA 2025.11.1.
# Usage (from Windows): wsl -d Ubuntu -- bash scripts/run_tests_wsl.sh /mnt/c/path/to/repo [pytest args]
set -euo pipefail
src="$1"; shift
work=~/kasa_tpap_test
rm -rf "$work/repo" && mkdir -p "$work/repo"
cp -r "$src/custom_components" "$src/tests" "$src/pyproject.toml" "$work/repo/"
cd "$work/repo"
. ../.venv/bin/activate
~/.uvboot/bin/uv pip install -q pytest-cov "ecdsa>=0.19.0" >/dev/null
timeout 600 python -m pytest -q -p no:cacheprovider --cov --cov-report=term-missing "$@"
