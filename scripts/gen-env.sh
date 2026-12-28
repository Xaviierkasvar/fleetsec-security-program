#!/usr/bin/env bash
# Genera el fichero local de variables con valores aleatorios.
# Uso: scripts/gen-env.sh [--force] [ruta]
set -euo pipefail
raiz="$(cd "$(dirname "$0")/.." && pwd)"
forzar=0
destino="$raiz/.env"
for arg in "$@"; do
  case "$arg" in
    --force) forzar=1 ;;
    -*) echo "opción desconocida: $arg" >&2; exit 2 ;;
    *) destino="$arg" ;;
  esac
done
if [[ -e "$destino" && "$forzar" -eq 0 ]]; then
  echo "Ya existe $destino; no se modifica (usa --force para regenerarlo)."
  exit 0
fi

aleatorio() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

pg_password="$(aleatorio 24)"
app_db_password="$(aleatorio 24)"
redis_password="$(aleatorio 24)"

umask 077
temporal="$(mktemp "${destino}.XXXXXX")"
trap 'rm -f "$temporal"' EXIT
cat > "$temporal" <<VARS
POSTGRES_PASSWORD=${pg_password}
APP_DB_PASSWORD=${app_db_password}
REDIS_PASSWORD=${redis_password}
DATABASE_URL=postgresql+psycopg://fleetsec_app:${app_db_password}@db:5432/fleetsec
REDIS_URL=redis://:${redis_password}@redis:6379/0
JWT_SIGNING_KEY=$(aleatorio 48)
JWT_ISSUER=fleetsec-api
JWT_AUDIENCE=fleetsec-clients
WEBHOOK_ALLOWED_HOSTS=example.com
DOCUMENTS_DIR=/app/documents
LOGIN_MAX_ATTEMPTS=5
LOGIN_WINDOW_SECONDS=300
LOG_LEVEL=INFO
SEED_ADMIN_PASSWORD=$(aleatorio 18)
SEED_USER_PASSWORD=$(aleatorio 18)
LAB_SEED_ADMIN_PASSWORD=$(aleatorio 18)
LAB_SEED_USER_PASSWORD=$(aleatorio 18)
VARS
mv "$temporal" "$destino"
echo "Creado $destino (permisos 600). Si ya había un volumen de base de datos, elimínalo: docker compose down -v"
