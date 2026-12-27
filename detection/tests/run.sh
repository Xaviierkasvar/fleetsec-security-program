#!/usr/bin/env bash
# Valida (sigma check) y ejecuta las reglas contra eventos sintéticos. Requiere uv.
set -euo pipefail
cd "$(dirname "$0")/.."
run=(uv run --no-project --isolated --python 3.13 --with-requirements tests/requirements.txt)
"${run[@]}" python tests/sigma_check.py sigma/
"${run[@]}" pytest -q -p no:cacheprovider tests/
