#!/usr/bin/env bash
# Busca secretos en el historial de todas las ramas y en el árbol actual. No se puede eximir.
# Uso: security/tools/secretos.sh
set -euo pipefail
source "$(dirname "$0")/lib.sh"
if [[ $(git -C "$RAIZ" rev-parse --is-shallow-repository) == true ]]; then
  echo "BLOQUEA: clon superficial; faltaría historial por analizar" >&2; exit 1
fi
arbol=$(mktemp -d); trap 'rm -rf "$arbol"' EXIT
huellas="$GATES/lab/.gitleaksignore"
montaje=(); ignorar=()
if [[ -f $huellas ]]; then
  montaje=(-v "$huellas:/huellas:ro"); ignorar=(--gitleaks-ignore-path /huellas)
fi
# La configuración y las huellas salen de GATES. Los comentarios de exención no cuentan.
gitleaks() { # carpeta de trabajo | modo | argumentos...
  local carpeta=$1 modo=$2; shift 2
  contenedor --network none -w "$carpeta" -v "$GATES/.gitleaks.toml:/gitleaks.toml:ro" -v "$arbol:/arbol:ro" \
    "${montaje[@]}" "$(imagen gitleaks)" "$modo" --no-banner --redact --ignore-gitleaks-allow --config /gitleaks.toml "$@"
}
rc=0

# --diff-merges muestra lo que se añade en el propio commit de fusión; --text, lo que un
# .gitattributes o un byte nulo harían pasar por binario.
registro="$SALIDA/gitleaks-historial.log"
historial() { gitleaks /src git --log-opts="--all --text --diff-merges=first-parent${1:+ $1}" "${@:2}" .; }
historial "" "${ignorar[@]}" 2>&1 | tee "$registro" || rc=1

# Si git avisa de algo o falla, Gitleaks deja de leer el historial y aun así devuelve 0.
# Mínimo que debe leer: los commits que añaden alguna línea, los únicos que pueden traer un secreto.
total=$(git -C "$RAIZ" log --all --text --diff-merges=first-parent --numstat --format=commit:%H |
  awk '/^commit:/ {n = 1; next} n && $1 > 0 {t++; n = 0} END {print t + 0}')
leidos=$(sed -E 's/\x1b\[[0-9;]*m//g' "$registro" | sed -nE 's/.* ([0-9]+) commits scanned.*/\1/p')
if ((total == 0 || ${leidos:-0} < total)) || grep -qE 'ERR|stderr is not empty|fatal:' "$registro"; then
  echo "BLOQUEA: historial incompleto (${leidos:-0} de $total commits con contenido)" >&2; rc=1
fi

# El árbol cubre lo que aún no está confirmado y sirve de segunda comprobación.
while IFS= read -r -d '' f; do
  if [[ -f $RAIZ/$f && ! -L $RAIZ/$f ]]; then printf '%s\0' "$f"; fi
done < <(git -C "$RAIZ" ls-files -z --cached --others --exclude-standard) |
  tar -C "$RAIZ" --null --files-from=- -cf - | tar -C "$arbol" -xf -
if [[ -z $(ls -A "$arbol") ]]; then echo "BLOQUEA: árbol vacío" >&2; exit 1; fi
gitleaks /arbol dir "${ignorar[@]}" . || rc=1

# Control positivo: sin la lista de huellas, las claves ficticias de V-10 deben detectarse.
conocido=lab/vulnerable/app/settings.py
if [[ -f $arbol/$conocido ]]; then
  if gitleaks /tmp dir --log-level error "/arbol/$conocido" || historial "-- $conocido" --log-level error; then
    echo "BLOQUEA: Gitleaks ya no detecta la credencial conocida del laboratorio" >&2; rc=1
  fi
  # Una huella exime archivo, regla y línea, sea cual sea el valor: aquí se fija el valor.
  if [[ $(sed -n '12p;16p;17p' "$arbol/$conocido" | sha256sum | cut -d' ' -f1) != ad7c567ded2b4b1beed0f965bef41ef74585e2d967e884bc0069b815ff535328 ]]; then
    echo "BLOQUEA: cambió una de las claves ficticias eximidas en $conocido" >&2; rc=1
  fi
fi
if ((rc == 0)); then echo "Historial y árbol limpios"; fi
exit $rc
