#!/usr/bin/env bash
# Prueba los gates y las reglas de Semgrep. En un PR, los que propone el PR.
# Uso: security/tools/pruebas.sh
# Va en un job propio: es código del PR y no debe compartir equipo con un gate.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
rc=0
gates() { (cd "$RAIZ/security/gates" && FLEETSEC_GATES=$RAIZ uv run --quiet --no-config --frozen "$@"); }
gates ruff check --no-cache . || rc=1
gates pytest || rc=1
"$RAIZ/security/semgrep/run.sh" reglas || rc=1
exit $rc
