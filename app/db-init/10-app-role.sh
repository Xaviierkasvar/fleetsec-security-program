#!/bin/sh
# Crea el rol de la aplicación sin privilegios de superusuario. Solo corre con el volumen vacío.
set -eu
: "${APP_DB_PASSWORD:?falta APP_DB_PASSWORD}"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_password="$APP_DB_PASSWORD" -v db="$POSTGRES_DB" <<'SQL'
CREATE ROLE fleetsec_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_password';
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO fleetsec_app;
GRANT USAGE, CREATE ON SCHEMA public TO fleetsec_app;
SQL
