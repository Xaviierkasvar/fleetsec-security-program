#!/usr/bin/env bash
# Terraform (fmt, validate, plan, test y mutaciones) y Checkov con la política propia.
# Uso: security/tools/iac.sh   (requiere terraform y haber ejecutado infra/scripts/init.sh)
set -euo pipefail
source "$(dirname "$0")/lib.sh"
"$RAIZ/infra/scripts/collect-evidence.sh"
(
  source "$RAIZ/infra/scripts/lib.sh"
  # Checkov devuelve 1 si hay fallos; decide el gate, que también falla si no hay informe.
  checkov --config-file .checkov.yaml -d . --output json || true
) >"$SALIDA/checkov.json"
gate checkov "$SALIDA/checkov.json"
