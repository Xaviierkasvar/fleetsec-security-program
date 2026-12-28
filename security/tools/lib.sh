# shellcheck shell=bash
# Funciones comunes de los gates. Se carga con source desde security/**/*.sh.
# GATES: repositorio del que salen los gates, sus reglas y las supresiones.
# RAIZ:  repositorio que se analiza. En un PR son distintos: GATES es main.
GATES=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
RAIZ=$(cd "${RAIZ:-$GATES}" && pwd)
export FLEETSEC_GATES=$GATES FLEETSEC_RAIZ=$RAIZ
SALIDA=${SALIDA:-$RAIZ/reports/security}
CACHE=${CACHE:-$RAIZ/reports/cache}
mkdir -p "$SALIDA" "$CACHE"

imagen() { # servicio de security/tools/compose.yml
  awk -v s="  $1:" '$0 == s {f=1; next} f && $1 == "image:" {print $2; ok=1; exit} END {exit !ok}' \
    "$GATES/security/tools/compose.yml"
}

gate() { # módulo | argumentos...
  local modulo=$1; shift
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$GATES/security/gates" \
    uv run --quiet --no-config --project "$GATES/security/gates" --frozen --no-dev python -m "fleetsec_gates.$modulo" "$@"
}

contenedor() { # opciones de docker run, imagen y argumentos
  docker run --rm --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
    -v "$RAIZ:/src:ro" -v "$GATES/security:/gates:ro" -w /src "$@"
}
