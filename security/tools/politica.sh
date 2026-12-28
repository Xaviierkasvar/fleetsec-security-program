#!/usr/bin/env bash
# Comprueba el propio pipeline: gates, supresiones, imágenes, scripts y workflows.
# Uso: security/tools/politica.sh
# Con GH_TOKEN, zizmor añade las comprobaciones en línea (SHA suplantados, Actions vulnerables).
set -euo pipefail
source "$(dirname "$0")/lib.sh"
rc=0
paso() { # nombre | orden...
  local nombre=$1; shift
  if "$@"; then echo "OK    $nombre"; else echo "FALLO $nombre"; rc=1; fi
}
# Las pruebas son las del código analizado: en un PR, las de los gates que propone.
gates() { (cd "$RAIZ/security/gates" && FLEETSEC_GATES=$RAIZ uv run --quiet --no-config --frozen "$@"); }
mapfile -t scripts < <(cd "$RAIZ" && ls security/*/*.sh)
en_linea=(--offline); [[ -n ${GH_TOKEN:-} ]] && en_linea=()

paso "estilo de los gates" gates ruff check --no-cache .
paso "pruebas de los gates" gates pytest
paso "supresiones y configuración" gate supresiones
paso "imágenes" gate imagenes
paso "actionlint" contenedor --network none "$(imagen actionlint)" -color
paso "shellcheck" contenedor --network none --entrypoint shellcheck "$(imagen actionlint)" \
  --norc --external-sources --source-path=SCRIPTDIR --severity=warning --shell=bash "${scripts[@]}"
# Sin carpeta de usuario, zizmor no puede crear la caché de sus consultas a GitHub.
paso "zizmor" contenedor --tmpfs /tmp:mode=1777 -e HOME=/tmp -e GH_TOKEN "$(imagen zizmor)" "${en_linea[@]}" --config /gates/tools/zizmor-config.yaml \
  --no-progress .github
exit $rc
