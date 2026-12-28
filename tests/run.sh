#!/usr/bin/env bash
# Ejecuta las pruebas contra PostgreSQL y Redis efímeros.
# Acepta argumentos de pytest; las rutas son relativas a tests/.
set -euo pipefail
raiz="$(cd "$(dirname "$0")/.." && pwd)"
sufijo="fleetsec-test-$$-$RANDOM"
pg="${sufijo}-db"
rd="${sufijo}-redis"
imagen_pg="postgres:17.12-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325"
imagen_redis="redis:8.12.2-alpine@sha256:7c001f908c1ff6b7cb87fabf75dce17abea4de0f4a4a1e26d94a43a7c2a4ddb2"

limpiar() { docker rm -f -v "$pg" "$rd" >/dev/null 2>&1 || true; }
trap limpiar EXIT

POSTGRES_PASSWORD="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
export POSTGRES_PASSWORD
docker run -d --name "$pg" -e POSTGRES_PASSWORD -p 127.0.0.1::5432 "$imagen_pg" >/dev/null
docker run -d --name "$rd" -p 127.0.0.1::6379 "$imagen_redis" >/dev/null

# pg_isready por TCP: el servidor temporal de inicialización solo escucha en el socket.
for _ in $(seq 1 120); do
  docker exec "$pg" pg_isready -q -h 127.0.0.1 -U postgres && docker exec "$rd" redis-cli ping >/dev/null 2>&1 && break
  sleep 0.5
done
docker exec "$pg" pg_isready -q -h 127.0.0.1 -U postgres

export TEST_DATABASE_URL="postgresql+psycopg://postgres:${POSTGRES_PASSWORD}@$(docker port "$pg" 5432/tcp)/postgres"
export TEST_REDIS_URL="redis://$(docker port "$rd" 6379/tcp)/0"
# Desde tests/ se aplica testpaths y no se recogen las pruebas de otros componentes.
cd "$raiz/tests"
export PYTHONDONTWRITEBYTECODE=1
# Las pruebas no deben depender de las credenciales AWS del equipo ni usarlas.
unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
unset AWS_CONTAINER_CREDENTIALS_RELATIVE_URI AWS_CONTAINER_CREDENTIALS_FULL_URI AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
uv run --project "$raiz/app" --frozen pytest -c pytest.ini "$@"
