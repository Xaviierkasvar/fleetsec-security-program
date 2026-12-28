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

Respuestas: registro 201 `{id, email, full_name, role}`; `/me` añade `national_id` y `phone`; búsqueda `[{id, full_name}]`; importación 201 con el viaje completo; webhook `{status_code, content_type, body}`; documentos `application/octet-stream`. Un recurso ajeno o inexistente responde 404 en ambos casos.

Límites de `app`: 414 si la ruta y la consulta superan 2 KiB o hay más de 50 parámetros; 408 si el cuerpo no llega en 10 s; 503 con `Retry-After` si no hay turno para calcular una contraseña. Las conexiones cuyas cabeceras no llegan en 10 s se cierran, y se admiten 1.200 a la vez.

## Variables de entorno

`make env` ejecuta `scripts/gen-env.sh`, que genera un archivo local, excluido de Git y con permisos 600, con valores aleatorios. No hay que escribir ninguna a mano. Si se regenera cuando ya existe el volumen de la base de datos, antes hay que ejecutar `make down`.

| Variable | Uso |
|---|---|
| `POSTGRES_PASSWORD` | Administrador de PostgreSQL; solo inicializa la base |
| `APP_DB_PASSWORD` | Rol `fleetsec_app`, sin privilegios de superusuario |
| `REDIS_PASSWORD` | Acceso a Redis |
| `DATABASE_URL`, `REDIS_URL` | Conexiones de la aplicación |
| `JWT_SIGNING_KEY` | Firma de tokens, mínimo 32 bytes. Sin ella la aplicación no arranca |
| `JWT_ISSUER`, `JWT_AUDIENCE` | Emisor y audiencia exigidos en cada token |
| `WEBHOOK_ALLOWED_HOSTS` | Destinos permitidos. `host` autoriza 80 y 443; `host:puerto`, solo ese puerto |
| `DOCUMENTS_DIR` | Carpeta de documentos |
| `LOGIN_MAX_ATTEMPTS`, `LOGIN_WINDOW_SECONDS` | Umbral y ventana del límite de autenticación |
| `LOG_LEVEL` | Nivel de log |
| `TRUSTED_PROXY_HOPS` | Proxies de confianza delante de la aplicación. `0`, por defecto: usa la IP de la conexión e ignora `X-Forwarded-For`. `N`: usa el valor N contando desde el final; si hay menos valores, la IP de la conexión |
| `DB_SSL_ROOT_CERT` | Certificados raíz para PostgreSQL. Por defecto, el paquete de RDS incluido en la imagen |
| `SEED_ADMIN_PASSWORD`, `SEED_USER_PASSWORD` | Contraseñas de los usuarios ficticios de `app` |
| `LAB_SEED_ADMIN_PASSWORD`, `LAB_SEED_USER_PASSWORD` | Las del laboratorio. Son distintas para que comprometer `lab` no dé acceso a `app` |

### Conexión en AWS

En ECS la aplicación no recibe contraseña de base de datos. Con `DB_AUTH=iam` se ignora `DATABASE_URL` y se usan `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER` y `AWS_REGION`: cada conexión nueva pide un token IAM y exige TLS con verificación del certificado. El valor por defecto, `DB_AUTH=password`, es el entorno local.

El esquema y el rol de aplicación los crea la tarea única `migrator`, con el comando `python -m fleetsec.migrate`. Es la única que lee la credencial maestra, en `DB_MASTER_SECRET` (JSON con `username` y `password`). `REDIS_URL` llega desde Secrets Manager con esquema `rediss://`.

## Logs de aplicación

JSON, una línea por evento, en stdout: `timestamp` (UTC ISO 8601), `level`, `logger`, `event`, `method`, `path`, `query`, `status`, `src_ip`, `user_id`, `request_id`, `sqli_suspect`. `query` va decodificada. La PII se redacta antes de emitir. `sqli_suspect` es booleano en el log de acceso y `null` en el resto: se calcula sobre la consulta original, porque la redacción puede borrar el propio ataque. La regla Sigma de SQL Injection consume `query` y `sqli_suspect`.

## Terraform

Módulo `infra/modules/security-baseline`; consumidor `infra/envs/demo`. `plan` corre sin cuenta AWS ni red hacia AWS. Prefijo de recursos `fleetsec-<entorno>`. Región principal `us-east-1`.

## Comandos (Makefile)

`make` sin argumentos los lista. `make verify` ejecuta los controles locales: `secrets`, `gates`, `semgrep`, `sca`, `test`, `sigma`, `ir-rehearsal`, `dast` e `iac`. Requiere el entorno detenido. No incluye el análisis de la imagen ni el SBOM, descritos en `security/README.md`, ni `make test-hooks`, que necesita Gitleaks instalado. `make exploits` y `make exploits-secure` van aparte, con el entorno levantado.
