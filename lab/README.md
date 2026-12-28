# Laboratorio vulnerable FleetSec

Gemela **deliberadamente insegura** de la API FleetSec. Reproduce el contrato de
`docs/contrato-tecnico.md` (mismas rutas y formas de respuesta que la app segura)
con defectos marcados en código (`V-NN`, `CWE-xxx`) para explotación y
remediación verificable.

> Solo laboratorio local. Escucha en `127.0.0.1`. El defecto está en la
> aplicación, no en el contenedor: la imagen corre como usuario sin privilegios.

## Estructura

| Ruta | Contenido |
|------|-----------|
| `vulnerable/app/` | API FastAPI con los 14 defectos |
| `vulnerable/imds/` | Mock del servicio de metadatos EC2 (169.254.169.254) |
| `vulnerable/requirements.txt` | Lock reproducible con hashes (`--require-hashes`) |
| `exploits/` | Un PoC por hallazgo, `run_all.py` y `run.sh` |
| `exploits/requirements.txt` | Dependencias de los PoC con hashes |
| `exploits/evidence/` | Evidencia versionada: `<id>.txt` (laboratorio) y `<id>.secure.txt` (app segura) |
| `compose.yml` | Servicios `lab`, `lab-db`, `imds`, `aws` (incluido desde la raíz) |
| `.gitleaksignore` | Huellas de los tres secretos deliberados (V-10) |

## Uso (comando único reproducible)

```bash
make env              # Contraseñas aleatorias, distintas para la app y el laboratorio
make up               # Levanta la app segura y el laboratorio
make exploits         # Ataca el laboratorio: 14 de 14 EXPLOTADO
make exploits-secure  # Los mismos PoC contra la app segura: 12 BLOQUEADO y 2 N/A
```

Los dos N/A son X-01 y X-02: sus rutas solo existen en el laboratorio, así que no hay nada que bloquear.

`lab/exploits/run.sh` crea el entorno con `uv` e instala las dependencias con `--require-hashes`. `run_all.py` ejecuta los PoC uno tras otro, porque V-07 agota a propósito el límite de intentos de la IP; oculta secretos y tokens, y guarda la evidencia. Termina con código 0 solo si todos cumplen lo esperado. Si V-08 no encuentra su propio registro en los logs del servicio atacado (`POC_LOG_CMD`), el resultado es ERROR, nunca BLOQUEADO. V-03 necesita salida a Internet para su flujo legítimo.

> `make up` levanta también el laboratorio, con ejecución remota de comandos y CORS abierto. Ejecútalo solo en un equipo local, no navegues por sitios ajenos mientras esté activo y ciérralo con `make down`. No lo uses en una VM de nube: su red ocupa `169.254.169.0/24` y taparía el servicio de metadatos real.

## Endurecimiento del contenedor y salida de red

Lo que el contenedor del laboratorio **sí** tiene restringido (ver `compose.yml`):

- Usuario sin privilegios (`uid 10001`; el IMDS, `uid 10002`), verificado con `id`.
- Sistema de ficheros de solo lectura (`read_only: true`) con `tmpfs` en `/tmp`.
- `cap_drop: ALL`, `no-new-privileges`, límites de memoria y de PID.
- Sin acceso al host: sin `docker.sock`, sin montajes del host.
- `lab-db` usa `tmpfs` para sus datos: nada persiste en disco.

Lo que **no** está aislado, a propósito y declarado sin ambigüedad:

- La red `metadata` es `internal: true`: no tiene salida a Internet. Conecta `lab` y
  `app` con el mock `imds` en 169.254.169.254, para probar el SSRF (V-03) contra
  ambas. Por eso `lab` y `app` también se alcanzan entre sí.
- La red `lab-net` es un puente normal con **salida a Internet** por NAT de Docker.
  El contenedor `lab` conserva esa salida **a propósito**: el endpoint de webhooks
  consulta URLs arbitrarias y el defecto SSRF (V-03) es precisamente esa capacidad.
  Por tanto, el contenedor **no** está aislado de la red: no se afirma lo contrario.
  Los PoC solo atacan servicios locales. La única petición a un tercero es legítima:
  V-03 consulta `http://example.com/`. Nada se dirige a AWS real.

## Catálogo de defectos

| ID | CWE | Endpoint | PoC |
|----|-----|----------|-----|
| V-01 | 89  | `GET /drivers/search` | `v01_sqli.py` |
| V-02 | 345 | `GET /me` (JWT) | `v02_jwt_none.py` |
| V-03 | 918 | `POST /webhooks/test` | `v03_ssrf.py` |
| V-04 | 611 | `POST /trips/import` | `v04_xxe.py` |
| V-05 | 915 | `POST /auth/register` | `v05_mass_assignment.py` |
| V-06 | 22  | `GET /documents` | `v06_path_traversal.py` |
| V-07 | 307 | `POST /auth/login` | `v07_rate_limiting.py` |
| V-08 | 359 | logs de la app | `v08_pii_logs.py` |
| V-09 | 639 | `GET /trips/{id}` | `v09_idor.py` |
| V-10 | 798 | `app/settings.py` | `v10_hardcoded.py` |
| X-01 | 78  | `GET /lab/ping` | `x01_cmd_injection.py` |
| X-02 | 502 | `POST /lab/restore` | `x02_insecure_deser.py` |
| X-03 | 862 | `GET /admin/users` | `x03_broken_authz.py` |
| X-04 | 942 | CORS | `x04_cors.py` |

El informe completo, con vectores CVSS, impacto Ley 1581 y remediación real de
`app/`, está en `docs/vapt/informe-vapt.md`.
