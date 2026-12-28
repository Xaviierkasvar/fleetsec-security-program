#!/usr/bin/env bash
# DAST: levanta app con Compose, inicia sesión, ejecuta ZAP y aplica el gate.
# Uso: security/zap/run.sh   (usa la imagen fleetsec-app:local; la construye si no existe)
set -euo pipefail
source "$(dirname "$0")/../tools/lib.sh"

# Compose y las contraseñas salen de main: los del PR podrían montar carpetas del runner o
# alterar el control antes de evaluarlo. Del PR solo se ejecuta la imagen, en su contenedor.
DAST_TRABAJO=$(mktemp -d); export DAST_TRABAJO
variables="$DAST_TRABAJO.env"
"$GATES/scripts/gen-env.sh" "$variables" >/dev/null
dc() {
  docker compose --project-name "${PROYECTO:-fleetsec-dast}" --env-file "$variables" --project-directory "$GATES" \
    -f "$GATES/docker-compose.yml" -f "$GATES/security/zap/compose.yml" "$@"
}
limpiar() {
  dc down --volumes --timeout 2 >/dev/null 2>&1 || echo "aviso: no se pudo retirar el entorno" >&2
  rm -rf "$DAST_TRABAJO" "$variables"
}
trap limpiar EXIT

docker image inspect fleetsec-app:local >/dev/null 2>&1 || docker build -q -t fleetsec-app:local "$RAIZ/app"
dc up --detach --no-build --wait --wait-timeout 90 app
url="http://$(dc port app 8000)"
curl -fsS "$url/openapi.json" -o "$SALIDA/openapi.json"
# ZAP solo genera cuerpos JSON y da error con application/xml. Se le quita ese cuerpo y el
# plan envía un XML válido. La cobertura se calcula sobre la especificación original.
jq '(.paths[][] | objects | select(.requestBody.content | has("application/json") | not)) |= del(.requestBody)' \
  "$SALIDA/openapi.json" >"$DAST_TRABAJO/openapi.json"
cp "$GATES/security/zap/plan.yaml" "$DAST_TRABAJO/"
# ZAP escribe con su propio usuario (uid 1000), que puede no ser el del runner.
chmod 777 "$DAST_TRABAJO"

# Login real como administrador: es el único rol que llega a todas las operaciones.
# La contraseña entra por stdin para que no figure en la lista de procesos.
clave=$(sed -n 's/^SEED_ADMIN_PASSWORD=//p' "$variables")
login() { # contraseña | opciones de curl
  local cuerpo
  cuerpo=$(printf '{"email":"admin@fleetsec.example","password":"%s"}' "$1"); shift
  curl -sS -H 'Content-Type: application/json' --data @- "$@" "$url/auth/login" <<<"$cuerpo"
}
token=$(login "$clave" -f | jq -er .access_token)
[[ ${GITHUB_ACTIONS:-} == true ]] && echo "::add-mask::$token"
export ZAP_AUTH_HEADER_VALUE="Bearer $token"

inicio=$SECONDS
dc up --detach --no-deps zap
contenedor_zap=$(dc ps --all --quiet zap)
ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$contenedor_zap")
codigo=$(timeout 270 docker wait "$contenedor_zap") || codigo="sin terminar a tiempo"
# Los registros quedan en la carpeta temporal hasta comprobar que no llevan el token.
dc logs --no-log-prefix zap >"$DAST_TRABAJO/zap.log" 2>&1
dc logs --no-log-prefix app >"$DAST_TRABAJO/app-access.log" 2>&1
echo "ZAP terminó con código $codigo en $((SECONDS - inicio)) s"

rm -f "$SALIDA"/{zap.json,zap.html,zap.log,app-access.log}
TOKEN=$token "$GATES/security/zap/publicar.sh" "$DAST_TRABAJO" "$SALIDA"
# 2 indica avisos del plan; cualquier otro valor distinto de 0 invalida el escaneo.
if [[ $codigo != 0 && $codigo != 2 ]]; then tail -n 40 "$SALIDA/zap.log"; exit 1; fi

# El umbral se elevó para el escaneo: se comprueba que el limitador sigue bloqueando.
estado=000
for _ in $(seq 1 110); do
  estado=$(login incorrecta -o /dev/null -w '%{http_code}')
  [[ $estado == 429 ]] && break
done
[[ $estado == 429 ]] || { echo "BLOQUEA: el limitador de login no respondió 429"; exit 1; }
echo "El limitador de login sigue activo"

gate zap evaluar "$SALIDA/zap.json" --spec "$SALIDA/openapi.json" --registro "$SALIDA/app-access.log" --ip "$ip" \
  --registro-zap "$SALIDA/zap.log"
