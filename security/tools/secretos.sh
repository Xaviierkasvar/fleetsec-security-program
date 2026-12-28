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

# Sin --diff-merges, git log -p no muestra lo que se añade en el propio commit de fusión.
gitleaks /src git "${ignorar[@]}" --log-opts="--all --diff-merges=first-parent" . || rc=1

# El árbol cubre lo que aún no está confirmado y sirve de segunda comprobación.
while IFS= read -r -d '' f; do
  if [[ -f $RAIZ/$f && ! -L $RAIZ/$f ]]; then printf '%s\0' "$f"; fi
done < <(git -C "$RAIZ" ls-files -z --cached --others --exclude-standard) |
  tar -C "$RAIZ" --null --files-from=- -cf - | tar -C "$arbol" -xf -
if [[ -z $(ls -A "$arbol") ]]; then echo "BLOQUEA: árbol vacío" >&2; exit 1; fi
gitleaks /arbol dir "${ignorar[@]}" . || rc=1

# Control positivo: sin la lista de huellas, la clave ficticia de V-10 debe detectarse.
if [[ -f $arbol/lab/vulnerable/app/settings.py ]] &&
  gitleaks /tmp dir --log-level error /arbol/lab/vulnerable/app/settings.py; then
  echo "BLOQUEA: Gitleaks ya no detecta la credencial conocida del laboratorio" >&2; rc=1
fi
if ((rc == 0)); then echo "Historial y árbol limpios"; fi
exit $rc
