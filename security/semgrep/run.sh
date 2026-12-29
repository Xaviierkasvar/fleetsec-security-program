#!/usr/bin/env bash
# Ejecuta Semgrep con las reglas propias y el ruleset público, y aplica el gate.
# Uso: security/semgrep/run.sh reglas            prueba las reglas propias
#      security/semgrep/run.sh app [--desde SHA] analiza app/ y los scripts propios, o solo lo cambiado desde SHA
#      security/semgrep/run.sh lab               exige detectar las fallas conocidas de lab/
set -euo pipefail
source "$(dirname "$0")/../tools/lib.sh"
modo=${1:?reglas, app o lab}; shift
img=$(imagen semgrep)

semgrep() { # sin red: ni el código ni las métricas salen del equipo
  contenedor --network none -e HOME=/tmp -v "$CACHE/semgrep-rules:/reglas:ro" "$img" semgrep "$@"
}

if [[ $modo == reglas ]]; then
  mkdir -p "$CACHE/semgrep-rules"
  semgrep --metrics=off --disable-version-check --test /gates/semgrep/rules
  exit
fi

# El ruleset público se fija por commit; su licencia impide copiarlo en este repositorio.
sha=$(<"$GATES/security/semgrep/ruleset.lock")
reglas="$CACHE/semgrep-rules"
if [[ $(git -C "$reglas" rev-parse HEAD 2>/dev/null) != "$sha" || -n $(git -C "$reglas" status --porcelain) ]]; then
  rm -rf "$reglas"
  git init -q "$reglas"
  git -C "$reglas" fetch -q --depth 1 https://github.com/semgrep/semgrep-rules "$sha"
  git -C "$reglas" -c advice.detachedHead=false checkout -q FETCH_HEAD
fi

# Los ficheros salen de Git y se pasan uno a uno: si se pasa la carpeta, Semgrep omite
# vendor/, tests/ y lo que supere 1 MB.
carpetas=(app security/gates/fleetsec_gates infra/scripts ir/scripts)
[[ $modo == lab ]] && carpetas=(lab/vulnerable)
lista="$SALIDA/semgrep-$modo.objetivos"
if [[ ${1:-} == --desde ]]; then
  # Semgrep CE analiza cada fichero por separado: los no modificados darían lo mismo.
  git -C "$RAIZ" diff --name-only --no-renames --diff-filter=d -z "${2:?falta el SHA}" HEAD -- "${carpetas[@]}" >"$lista.git"
  if [[ ! -s $lista.git ]]; then echo "El PR no modifica ficheros de ${carpetas[*]}"; rm "$lista.git"; exit 0; fi
else
  git -C "$RAIZ" ls-files -z --cached --others --exclude-standard -- "${carpetas[@]}" >"$lista.git"
fi
objetivos=()
while IFS= read -r -d '' f; do
  # Un enlace roto también se pasa: debe bloquear.
  if [[ -e $RAIZ/$f || -L $RAIZ/$f ]]; then objetivos+=("$f")
  # En local puede ser un borrado sin confirmar; en Actions, algo ocultó el fichero.
  elif [[ ${GITHUB_ACTIONS:-} == true ]]; then echo "BLOQUEA: $f está en Git pero no en disco"; exit 1; fi
done < <(sort -zu "$lista.git")
rm "$lista.git"
if ((${#objetivos[@]} == 0)); then echo "BLOQUEA: ${carpetas[*]} no tiene ficheros que analizar"; exit 1; fi
printf '%s\0' "${objetivos[@]}" >"$lista"

informe="$SALIDA/semgrep-$modo.json"
# --disable-nosem: un comentario no silencia nada; solo cuenta suppressions.yaml.
# Ante un objetivo no válido, como un enlace simbólico, Semgrep falla y el gate bloquea.
semgrep scan --metrics=off --disable-version-check --disable-nosem --max-target-bytes 0 --quiet --json \
  --config /gates/semgrep/rules --config /reglas/python --config /reglas/dockerfile/security \
  -- "${objetivos[@]}" >"$informe"
gate sast "$modo" "$informe" --objetivos "$lista"
