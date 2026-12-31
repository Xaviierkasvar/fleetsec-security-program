#!/usr/bin/env bash
# Prueba que los hooks rechazan secretos y mensajes fuera de convención. Usa un repo temporal.
set -euo pipefail
for orden in gitleaks python3; do
  command -v "$orden" >/dev/null || { echo "Falta $orden" >&2; exit 2; }
done
root=$(git rev-parse --show-toplevel)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail=0
expect() { # expect <0|1> <descripción> <comando...>
  local want=$1 name=$2 got=0; shift 2
  "$@" >/dev/null 2>&1 || got=$?
  if [[ $got == "$want" ]]; then echo "OK    $name"; else echo "FALLO $name"; fail=1; fi
}
# 1 solo si detecta un secreto. Un fallo de Gitleaks devuelve 2 y no pasa por rechazo.
scan() {
  local codigo=0
  gitleaks dir --no-banner --exit-code 7 --config "$root/.gitleaks.toml" "$1" || codigo=$?
  case $codigo in 0) return 0 ;; 7) return 1 ;; *) return 2 ;; esac
}
mkdir "$tmp"/{aws,jwt,firma,tipo,defecto,campo,nombres,db,env,compose,crlf,props,ruta,refs,clean}
rnd() { python3 -c "import secrets,sys;print(''.join(secrets.choice(sys.argv[1]) for _ in range(int(sys.argv[2]))))" "$1" "$2"; }
b64() { printf '%s' "$1" | base64 -w0 | tr '+/' '-_' | tr -d '='; }
echo "key = \"AKIA$(rnd ABCDEFGHIJKLMNOPQRSTUVWXYZ234567 16)\"" > "$tmp/aws/a.py"
echo "t = \"$(b64 '{"alg":"HS256","typ":"JWT"}').$(b64 "{\"sub\":\"$(rnd abcdef0123456789 12)\",\"role\":\"admin\"}").$(rnd ABCDEFabcdef0123456789 43)\"" > "$tmp/jwt/a.py"
echo "JWT_SIGNING_KEY = \"clave-$(rnd abcdefXYZ0123456789 24)\"" > "$tmp/firma/a.py"
echo "jwt_signing_key: str | None = \"clave-$(rnd abcdefXYZ0123456789 24)\"" > "$tmp/tipo/a.py"
echo "k = os.environ.get(\"JWT_SIGNING_KEY\", \"frase-larga-de-firma-flota\")" > "$tmp/defecto/a.py"
echo "jwt_signing_key: SecretStr = SecretStr(\"clave-$(rnd abcdefXYZ0123456789 24)\")" > "$tmp/campo/a.py"
echo 'obligatorias = ["JWT_SIGNING_KEY", "WEBHOOK_ALLOWED_HOSTS"]' > "$tmp/nombres/a.py"
echo "url = \"postgresql://app:$(rnd abcdefXYZ0123456789 16)@db:5432/x\"" > "$tmp/db/a.py"
echo "APP_DB_PASSWORD=Flota.$(rnd abcdef 8)" > "$tmp/env/.env"
printf 'environment:\n  POSTGRES_PASSWORD: Flota.%s\n' "$(rnd abcdef 8)" > "$tmp/compose/compose.yml"
printf 'MYSQL_ROOT_PASSWORD=Flota.%s\r\n' "$(rnd abcdef 8)" > "$tmp/crlf/.env"
printf 'db.password=Flota.%s\n' "$(rnd abcdef 8)" > "$tmp/props/app.properties"
printf 'DB_PASSWORD: /run/secrets/clave-bd\n' > "$tmp/ruta/app.yml"
printf 'environment:\n  POSTGRES_PASSWORD: ${DB_PASSWORD:?falta}\n  JWT_SIGNING_KEY: ${JWT_SIGNING_KEY}\n' > "$tmp/refs/compose.yml"
echo 'url = os.environ["DATABASE_URL"]' > "$tmp/clean/a.py"
expect 1 "clave AWS rechazada" scan "$tmp/aws"
expect 1 "JWT rechazado" scan "$tmp/jwt"
expect 1 "clave de firma JWT rechazada" scan "$tmp/firma"
expect 1 "clave JWT con anotación de tipo rechazada" scan "$tmp/tipo"
expect 1 "clave JWT como valor por defecto rechazada" scan "$tmp/defecto"
expect 1 "clave JWT dentro de una llamada rechazada" scan "$tmp/campo"
expect 0 "lista de nombres de variables aceptada" scan "$tmp/nombres"
expect 1 "contraseña de BD rechazada" scan "$tmp/db"
expect 1 "contraseña de BD sin comillas en .env rechazada" scan "$tmp/env"
expect 1 "contraseña de BD sin comillas en Compose rechazada" scan "$tmp/compose"
expect 1 "contraseña root de BD con fin de línea de Windows rechazada" scan "$tmp/crlf"
expect 1 "contraseña de BD en .properties rechazada" scan "$tmp/props"
expect 0 "ruta a un secreto montado aceptada" scan "$tmp/ruta"
expect 0 "referencias a variables en Compose aceptadas" scan "$tmp/refs"
expect 0 "código limpio aceptado" scan "$tmp/clean"
echo 'arreglos varios' > "$tmp/bad"; echo 'feat(app): agrega login' > "$tmp/good"
expect 1 "mensaje fuera de convención rechazado" "$root/scripts/check-commit-msg.sh" "$tmp/bad"
expect 0 "mensaje convencional aceptado" "$root/scripts/check-commit-msg.sh" "$tmp/good"
exit $fail
