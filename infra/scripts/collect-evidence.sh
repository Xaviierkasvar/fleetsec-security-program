#!/usr/bin/env bash
# Regenera infra/evidence. Cada comprobación corre en paralelo y el script falla
# si falla cualquiera. Requiere haber ejecutado antes scripts/init.sh.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

out="$INFRA/evidence"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
cd "$INFRA/envs/demo"
if ! terraform validate -no-color >/dev/null 2>&1 && [[ ! -f .terraform/modules/modules.json ]]; then
  echo "Falta inicializar: ejecuta infra/scripts/init.sh" >&2
  exit 2
fi

run() { # archivo de salida | comando...
  local file=$1 rc=0; shift
  { echo "\$ $*"; "$@" 2>&1 || rc=$?; echo "[código de salida: $rc]"; } >"$out/$file"
  return $rc
}
plan() {
  terraform plan -no-color -out="$work/plan" >"$out/plan.txt" 2>&1 || return 1
  terraform show -json "$work/plan" | jq '{
    recursos: (.resource_changes | length),
    acciones: ([.resource_changes[].change.actions[]] | group_by(.) | map({(.[0]): length}) | add),
    por_tipo: ([.resource_changes[].type] | group_by(.) | map({(.[0]): length}) | add)
  }' >"$out/plan-resumen.json"
  # El diseño completo no puede perder recursos por un interruptor. Si cambia, se actualiza aquí.
  jq -e '.recursos == 458' "$out/plan-resumen.json" >/dev/null
}
scan() {
  local rc=0
  checkov --config-file .checkov.yaml -d . --quiet >"$out/checkov.txt" || rc=$?
  checkov --config-file .checkov.yaml -d . --output json >"$work/checkov.json" || rc=$?
  jq '{
    version: .summary.checkov_version,
    aprobados: .summary.passed, fallidos: .summary.failed, omitidos: .summary.skipped,
    politica_propia_ejecutada: ([.results.passed_checks[] | select(.check_id == "CKV_FLEETSEC_1")] | length),
    omisiones: ([.results.skipped_checks[] | {check_id, recurso: (.resource | sub("\\[.*"; "")), motivo: .check_result.suppress_comment}] | unique)
  }' "$work/checkov.json" >"$out/checkov-resumen.json"
  jq -e '.politica_propia_ejecutada > 0 and .fallidos == 0' "$out/checkov-resumen.json" >/dev/null || rc=1
  return $rc
}

pids=(); names=()
bg() { names+=("$1"); shift; "$@" & pids+=($!); }
bg fmt run fmt.txt terraform fmt -check -recursive "$INFRA"
bg validate run validate.txt terraform validate -no-color
bg plan plan
bg test run test.txt terraform test -no-color
bg validate-aws-demo run validate-aws-demo.txt terraform -chdir="$INFRA/envs/aws-demo" validate -no-color
bg test-aws-demo run test-aws-demo.txt terraform -chdir="$INFRA/envs/aws-demo" test -no-color
bg script-aws-demo run test-aws-demo-script.txt "$INFRA/scripts/test-aws-demo.sh"
bg mutaciones run test-mutations.txt "$INFRA/scripts/test-mutations.sh"
bg politica run test-policy.txt "$INFRA/scripts/test-policy.sh"
bg checkov scan

rc=0
for i in "${!pids[@]}"; do
  if wait "${pids[$i]}"; then echo "OK    ${names[$i]}"; else echo "FALLO ${names[$i]}"; rc=1; fi
done
sed -i "s|$INFRA|infra|g" "$out"/*.txt
exit $rc
