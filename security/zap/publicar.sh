#!/usr/bin/env bash
# Copia los informes del DAST a la carpeta de artefactos solo si ninguno contiene el token.
# Uso: TOKEN=... security/zap/publicar.sh <origen> <destino>
set -euo pipefail
: "${TOKEN:?falta el token}"
origen=${1:?falta el origen} destino=${2:?falta el destino}
informes=()
for f in zap.log app-access.log zap.json zap.html; do
  if [[ -f $origen/$f ]]; then informes+=("$origen/$f"); fi
done
if ((${#informes[@]} == 0)); then echo "BLOQUEA: no hay informes que publicar"; exit 1; fi
# grep devuelve 1 si no hay coincidencias; un error de lectura (2) también debe bloquear.
# El patrón entra por un descriptor para que el token no figure en la lista de procesos.
rc=0; grep -qF -f <(printf '%s' "$TOKEN") -- "${informes[@]}" || rc=$?
if ((rc != 1)); then echo "BLOQUEA: el token aparece en los informes o no se pudieron leer; no se publican"; exit 1; fi
cp "${informes[@]}" "$destino/"
