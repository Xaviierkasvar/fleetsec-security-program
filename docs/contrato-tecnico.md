# Contrato técnico

Fuente única de rutas, puertos, variables y formatos compartidos entre la aplicación, el laboratorio, el pipeline, la infraestructura y la detección. Si algo cambia, cambia primero aquí.

## Componentes locales

Todos los puertos se publican solo en `127.0.0.1`.

| Servicio Compose | Puerto host | Perfil | Función |
|---|---|---|---|
| `app` | 8000 | por defecto | API segura |
| `lab` | 8001 | por defecto | Gemela vulnerable. Nunca se despliega |
| `db` | no publicado | por defecto | PostgreSQL 17 de `app` |
| `lab-db` | no publicado | por defecto | PostgreSQL 17 exclusivo de `lab`, en red separada |
| `redis` | no publicado | por defecto | Contadores de rate limiting |
| `imds` | no publicado | por defecto | Mock de metadatos EC2 en 169.254.169.254, solo en la red `metadata`, a la que se conectan `lab` y `app` |
| `aws` | 5000 | por defecto | moto: AWS simulado |

`docker-compose.yml` define `app`, `db` y `redis`, e incluye `lab/compose.yml`, que define `lab`, `lab-db`, `imds` y `aws`.

## API (idéntica en `app` y `lab`)

| Método y ruta | Autenticación | Descripción | Falla en `lab` |
|---|---|---|---|
| GET `/health` | No | Estado | |
| POST `/auth/register` | No | Crea usuario `driver` | V-05 |
| POST `/auth/login` | No | Entrega JWT Bearer | V-07, V-08, V-10 |
| GET `/me` | Bearer | Usuario actual | V-02 |
| GET `/drivers/search?q=` | Bearer | Busca conductores por nombre | V-01 |
| GET `/vehicles` | Bearer | Lista vehículos | |
| GET `/trips` | Bearer | Viajes propios | |
| GET `/trips/{trip_id}` | Bearer | Detalle de viaje | V-09 |
| POST `/trips/import` | Bearer | Importa viaje, cuerpo `application/xml` | V-04 |
| GET `/documents?file=` | Bearer | Descarga documento | V-06 |
| POST `/webhooks/test` | Bearer | JSON `{"url": "..."}`; consulta la URL y devuelve su respuesta | V-03 |
| GET `/admin/users` | Bearer admin | Lista usuarios | adicional: CWE-862 |

Cuerpos: registro `{email, password, full_name, national_id, phone}`; login `{email, password}` con respuesta `{access_token, token_type}`.
XML de viaje: `<trip><origin/><destination/><distance_km/></trip>`.

Usuarios semilla ficticios: `admin@fleetsec.example`, `ana@fleetsec.example`, `beto@fleetsec.example`. Sus contraseñas se leen de `SEED_ADMIN_PASSWORD` y `SEED_USER_PASSWORD`.

## Variables de entorno de `app`

`DATABASE_URL`, `REDIS_URL`, `JWT_SIGNING_KEY` (mínimo 32 bytes; sin ella no arranca), `JWT_ISSUER`, `JWT_AUDIENCE`, `WEBHOOK_ALLOWED_HOSTS`, `DOCUMENTS_DIR`, `LOGIN_MAX_ATTEMPTS`, `LOGIN_WINDOW_SECONDS`, `LOG_LEVEL`. `make env` genera un `.env` local con valores aleatorios; `.env.example` solo contiene nombres.

## Logs de aplicación

JSON, una línea por evento, en stdout: `timestamp` (UTC ISO 8601), `level`, `logger`, `event`, `method`, `path`, `query`, `status`, `src_ip`, `user_id`, `request_id`. `query` va decodificada. La PII se redacta antes de emitir. La regla Sigma de SQL Injection consume estos campos.

## Terraform

Módulo `infra/modules/security-baseline`; consumidor `infra/envs/demo`. `plan` corre sin cuenta AWS ni red hacia AWS. Prefijo de recursos `fleetsec-<entorno>`. Región principal `us-east-1`.

## Comandos (Makefile)

`make env`, `make up`, `make down`, `make hooks`, `make test-hooks`, `make test`, `make exploits`, `make semgrep`, `make sca`, `make iac`, `make sigma`, `make report`, `make verify` (todo lo anterior).
