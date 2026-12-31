---
title: "Informe VAPT — API FleetSec"
subtitle: "Evaluación de seguridad de aplicaciones y remediación verificada"
author: "Programa de Seguridad FleetSec"
date: "2026-12-29"
lang: es
---

# Resumen ejecutivo

Se evaluó la seguridad de la API de telemetría de FleetSec, el servicio que
gestiona los datos de conductores, vehículos y viajes. La evaluación se hizo en
un entorno de laboratorio, sobre una copia preparada para pruebas, sin tocar
sistemas en producción ni datos reales.

**El resultado de la copia evaluada es de riesgo crítico.** Se encontraron y
confirmaron catorce debilidades, todas comprobadas con una prueba real. Por sí
solas, varias de ellas permitirían a un atacante en Internet hacerse pasar por un
administrador, descargar la base de datos completa de conductores —con sus
nombres, números de cédula y teléfonos— o robar las llaves de acceso a la nube de
la empresa.

Las tres más graves son:

1. **Entrar sin contraseña.** El servicio aceptaba credenciales de sesión
   falsificadas, y además guardaba su llave de seguridad escrita dentro del
   propio código. Cualquiera que la conociera podía entrar como administrador.
2. **Llevarse la base de datos.** Un campo de búsqueda mal protegido permitía
   leer toda la información almacenada, incluidas las contraseñas, y también
   modificarla.
3. **Robar las llaves de la nube.** El servicio consultaba cualquier dirección
   que se le indicara, lo que permitía obtener las credenciales del servidor y
   avanzar hacia el resto de la infraestructura.

Todas estas debilidades afectan a datos personales protegidos por la Ley 1581 de
2012, por lo que un incidente real obligaría a notificar a la Superintendencia de
Industria y Comercio.

**Qué se hizo.** Se desarrolló y se validó una versión corregida del servicio.
Repetidas las catorce pruebas de ataque contra esa versión, ninguna funcionó: doce
fueron rechazadas y las otras dos no tienen dónde aplicarse, porque se eliminó la
función que atacaban.

**Acción inmediata recomendada:**

1. Desplegar la versión corregida.
2. Cambiar la llave de sesiones y todas las credenciales que estuvieron expuestas.
3. Mantener activo el control automático que impide que estos fallos vuelvan a producción.

# Alcance y método

- **Qué se evaluó:** la API de telemetría de FleetSec y todos los puntos de
  acceso de su contrato (`docs/contrato-tecnico.md`), en dos versiones: una copia con los fallos
  (laboratorio) y la versión corregida.
- **Entorno:** laboratorio local. Ningún ataque sale de él. La única petición externa
  es legítima: el flujo permitido de V-03 consulta `http://example.com/`.
- **Enfoque:** caja gris, con cuentas de prueba de conductor y de administrador.
- **Fecha:** 2026-12-29, última ejecución.

**Reproducibilidad y evidencia.** Cada prueba se ejecuta con un único comando y
deja su evidencia versionada en `lab/exploits/evidence/`, la carpeta a la que se
refieren las rutas `evidence/` de este informe:

- **Copia vulnerable** — `make exploits` → **14/14 EXPLOTADO**.
  Evidencia: `evidence/<id>.txt`.
- **Versión corregida** — `make exploits-secure` → **12/14 BLOQUEADO + 2 N/A**.
  Evidencia: `evidence/<id>.secure.txt`.

Cada prueba distingue tres resultados: **EXPLOTADO**, **BLOQUEADO** (rechazo con
la señal concreta esperada y flujo legítimo verificado antes) y **ERROR / no
concluyente**. Las dos pruebas adicionales X-01 y X-02 atacan rutas que **no
existen** en la versión corregida: se marcan **N/A (superficie eliminada)** y no
se cuentan como bloqueadas. Los secretos y tokens de la evidencia se redactan de
forma determinista (clase y longitud).


# Fichas por hallazgo

Los puntajes se calculan con `docs/vapt/cvss_scores.py` (librería `cvss`); ver
`docs/vapt/cvss_scores.md`. Cada ficha da **dos vectores calculados**: el que
reproduce exactamente la referencia del enunciado y el **contextual** (la
explotación real en FleetSec), con el motivo de la diferencia. El contextual solo
puntúa impactos que la prueba demuestra o que se siguen directamente de ella. OWASP se cita en la
edición 2021. Los artículos de la Ley 1581 se toman de `infra/compliance.md`.

Convención: `register` y `login` son públicos (PR:N); el resto de endpoints exige
un token de conductor (PR:L).

## V-01 · SQL Injection — CWE-89

- **CVSS v3.1:**
    - Referencia: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8.
    - Contextual `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = **8.8 (High)** (la búsqueda exige token de conductor).
- **OWASP 2021:** A03 Injection.
- **Impacto C/I/D:** Confidencialidad **alta** (lectura de credenciales) e Integridad **alta** (se modificó un registro), ambas demostradas. Disponibilidad **alta** por deducción: la misma vía admite borrar, y no se ejecutó. **Ley 1581:** art. 4(g) seguridad y 4(h) confidencialidad: exposición de datos de todos los conductores.
- **PoC:** `lab/exploits/v01_sqli.py` — `GET /drivers/search?q=` con `zzz' UNION SELECT id, email || '|' || password FROM users-- -` para leer credenciales, y `z'; UPDATE users SET full_name='X' WHERE id=…-- -` para modificar un usuario creado por la prueba.
- **Flujo legítimo comprobado:** `GET /drivers/search?q=Ana` encuentra a Ana Ficticia (200).
- **Evidencia:** `evidence/v01_sqli.txt` · `evidence/v01_sqli.secure.txt`.
- **Remediación real** (`app/fleetsec/repositories.py`): consulta por ORM con parámetros enlazados y escape del comodín — `select(User).where(User.role == "driver", User.full_name.icontains(texto, autoescape=True)).limit(50)`.
- **Antes** (`lab/vulnerable/app/main.py`, `drivers_search`) **y después:**

  ```python
  # antes
  sql = f"SELECT id, full_name FROM users WHERE full_name LIKE '%{q}%'"
  cur.execute(sql)
  # después
  select(User).where(User.role == "driver", User.full_name.icontains(texto, autoescape=True))
  ```

- **Prueba:** `tests/security/test_v01_sqli.py`.

## V-02 · Broken Authentication / JWT alg:none — CWE-345

- **CVSS v3.1:**
    - Referencia: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` = 9.1.
    - Contextual, igual: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` = **9.1 (Critical)** (forjar el token no exige autenticarse).
- **OWASP 2021:** A07 Identification and Authentication Failures, por el efecto. OWASP asigna CWE-345 a A08.
- **Impacto C/I/D:** C **alta** e I **alta** (suplantación de cualquier usuario, incluido admin); D nula. **Ley 1581:** art. 4(f) acceso restringido: cualquiera accede a datos de cualquier titular.
- **PoC:** `lab/exploits/v02_jwt_none.py` — token con `{"alg":"none"}`, sin firma, con `iss`/`aud`/`exp` reales (sub=1, role=admin). `GET /me` -> 200.
- **Flujo legítimo comprobado:** un token emitido por `/auth/login` accede a `/me` (200).
- **Evidencia:** `evidence/v02_jwt_none.txt` · `evidence/v02_jwt_none.secure.txt` (401).
- **Remediación real** (`app/fleetsec/security.py`): `jwt.decode(..., algorithms=["HS256"], issuer=…, audience=…, options={"require":["exp","iat","iss","aud","sub"]})`; firma obligatoria y `sub` numérico.
- **Antes** (`lab/vulnerable/app/security.py`, `current_claims`) **y después:**

  ```python
  # antes
  if jwt.get_unverified_header(token).get("alg") == "none":
      return jwt.decode(token, options={"verify_signature": False})
  # después
  jwt.decode(token, clave, algorithms=["HS256"], issuer=…, audience=…,
             options={"require": ["exp", "iat", "iss", "aud", "sub"]})
  ```

- **Prueba:** `tests/security/test_v02_jwt.py`.

## V-03 · SSRF — CWE-918

- **CVSS v3.1:**
    - Referencia: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:L` = 8.8 (la referencia solo se reproduce con UI:R e impacto en I/A).
    - Contextual `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` = **7.7 (High)** (exige token, no hace falta una víctima y solo se demostró el robo de credenciales; lo que permitieran hacer después depende del rol).
- **OWASP 2021:** A10 Server-Side Request Forgery.
- **Impacto C/I/D:** C **alta** (robo de credenciales del rol), con cambio de ámbito al plano de metadatos; I y D sin demostrar. **Ley 1581:** art. 4(g): el robo de credenciales abre la puerta a los datos personales almacenados.
- **PoC:** `lab/exploits/v03_ssrf.py` — `POST /webhooks/test` apuntando al servicio de metadatos de EC2 (`169.254.169.254`), en la ruta de credenciales IAM del rol (`.../iam/security-credentials/<rol>`); devuelve las credenciales (mock IMDS).
- **Flujo legítimo comprobado:** `POST /webhooks/test` a un host permitido (`example.com`) responde 200. Requiere salida a Internet; sin ella, el resultado es ERROR.
- **Relación con el incidente (bloque 04):** es la **misma clase de técnica** (robo de credenciales de instancia) observada en el activo 10.0.2.45, pero según `ir/rca.md` el SSRF tiene **confianza baja** como vector de entrada del incidente; no se afirma que sea «el vector» ni «el mismo patrón».
- **Evidencia:** `evidence/v03_ssrf.txt` · `evidence/v03_ssrf.secure.txt` (400).
- **Remediación real** (`app/fleetsec/ssrf.py`): allowlist de host y puerto, solo http/https, resolución DNS con rechazo de direcciones no públicas (`is_public_address`), conexión a la IP ya validada (anti DNS-rebinding), sin redirecciones, con tope de tiempo y tamaño.
- **Antes** (`lab/vulnerable/app/main.py`, `webhooks_test`) **y después:**

  ```python
  # antes
  with httpx.Client(timeout=5.0, follow_redirects=True) as client:
      resp = client.get(url)
  # después
  esquema, host, puerto, ruta = self.check(url)   # lista permitida
  ip = self.resolve(host, puerto)                 # rechaza direcciones no públicas
  ```

- **Prueba:** `tests/security/test_v03_ssrf.py`.

## V-04 · XXE — CWE-611

- **CVSS v3.1:**
    - Referencia: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L` = 8.6.
    - Contextual `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = **6.5 (Medium)** (importación autenticada; solo se demostró lectura).
- **OWASP 2021:** A05 Security Misconfiguration.
- **Impacto C/I/D:** C **alta** (lectura de archivos locales); I y D sin demostrar. **Ley 1581:** art. 4(g): acceso a ficheros del servidor donde pueden residir datos o secretos.
- **PoC:** `lab/exploits/v04_xxe.py` — DOCTYPE con una entidad externa `SYSTEM "file:///etc/hostname"` que exfiltra el archivo local en el campo `origin`.
- **Flujo legítimo comprobado:** `POST /trips/import` con un `<trip>` válido crea el viaje (201).
- **Evidencia:** `evidence/v04_xxe.txt` · `evidence/v04_xxe.secure.txt` (400).
- **Remediación real** (`app/fleetsec/xml_import.py`): `defusedxml.ElementTree.fromstring(..., forbid_dtd=True, forbid_entities=True, forbid_external=True)` y validación estricta de la estructura.
- **Antes** (`lab/vulnerable/app/main.py`, `trips_import`) **y después:**

  ```python
  # antes
  etree.XMLParser(resolve_entities=True, no_network=False, load_dtd=True)
  # después
  fromstring(cuerpo, forbid_dtd=True, forbid_entities=True, forbid_external=True)
  ```

- **Prueba:** `tests/security/test_v04_xxe.py`.

## V-05 · Mass Assignment — CWE-915

- **CVSS v3.1:**
    - Referencia: `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` = 8.1 (solo se reproduce con AC:H e impacto total).
    - Contextual `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` = **8.2 (High)** (registro público; el rol de administrador permite leer los datos de todos, y el atacante solo altera su propio privilegio).
- **OWASP 2021:** A08 Software and Data Integrity Failures.
- **Impacto C/I/D:** C **alta** (un administrador lista los datos de todos los usuarios), I baja (el atacante cambia su propio rol), D nula. **Límite:** el laboratorio tampoco comprueba el rol (X-03), así que la prueba demuestra que el rol se concede, no lo que se hace con él. **Ley 1581:** art. 4(f): privilegios indebidos sobre datos de titulares.
- **PoC:** `lab/exploits/v05_mass_assignment.py` — `POST /auth/register` con `"role":"admin"`.
- **Flujo legítimo comprobado:** `POST /auth/register` sin `role` crea un conductor (201, role=driver).
- **Evidencia:** `evidence/v05_mass_assignment.txt` · `evidence/v05_mass_assignment.secure.txt` (422).
- **Remediación real** (`app/fleetsec/schemas.py`, `routes/auth.py`): `RegisterIn` con `extra="forbid"` y sin campo `role`; el rol se fija a `driver` en el servidor.
- **Antes** (`lab/vulnerable/app/main.py`, `register`) **y después:**

  ```python
  # antes
  cols = ["email", "password", "full_name", "national_id", "phone", "role"]
  values = [body.get(c) for c in cols]
  # después
  model_config = ConfigDict(extra="forbid")   # RegisterIn no tiene campo role
  role="driver"                               # lo fija el servidor
  ```

- **Prueba:** `tests/security/test_v05_mass_assignment.py`.

## V-06 · Path Traversal — CWE-22

- **CVSS v3.1:**
    - Referencia: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` = 7.5.
    - Contextual `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = **6.5 (Medium)** (descarga autenticada).
- **OWASP 2021:** A01 Broken Access Control.
- **Impacto C/I/D:** C **alta** (lectura de archivos arbitrarios); I y D nulas. **Ley 1581:** art. 4(g) seguridad: la carpeta guarda licencias de conducción de otros titulares.
- **PoC:** `lab/exploits/v06_path_traversal.py` — `GET /documents?file=../secret.txt` y otras tres variantes. Solo cuenta como bloqueado si las cuatro responden 404.
- **Flujo legítimo comprobado:** `GET /documents?file=manual-conductor.txt` devuelve el documento (200).
- **Evidencia:** `evidence/v06_path_traversal.txt` · `evidence/v06_path_traversal.secure.txt` (404).
- **Remediación real** (`app/fleetsec/documents.py`): nombre validado por regex, exigir `ruta.resolve().parent == raiz`, apertura con `O_NOFOLLOW`, solo ficheros regulares y tope de tamaño; además autorización por propietario.
- **Antes** (`lab/vulnerable/app/main.py`, `documents`) **y después:**

  ```python
  # antes
  path = os.path.join(settings.DOCUMENTS_DIR, file)
  with open(path, "rb") as fh:
  # después
  if ruta.resolve().parent != raiz:
      raise DocumentUnavailable
  os.open(ruta, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
  ```

- **Prueba:** `tests/security/test_v06_path_traversal.py`.

## V-07 · Falta de Rate Limiting — CWE-307

- **CVSS v3.1:**
    - Referencia: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` = 7.5.
    - Contextual, igual: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` = **7.5 (High)** (login público).
- **OWASP 2021:** A07 Identification and Authentication Failures.
- **Impacto C/I/D:** C **alta** (toma de cuenta por fuerza bruta); I y D nulas. **Ley 1581:** art. 4(g) seguridad: no hay medida que impida el acceso no autorizado a la cuenta de un titular.
- **PoC:** `lab/exploits/v07_rate_limiting.py` — fuerza bruta sobre `POST /auth/login`. La contraseña real se coloca como **último candidato** para demostrar *credential stuffing*: en la copia vulnerable se alcanza tras 46 intentos sin bloqueo; en la versión corregida aparece 429 antes de llegar.
- **Flujo legítimo comprobado:** un login correcto responde 200 antes de iniciar el stuffing.
- **Evidencia:** `evidence/v07_rate_limiting.txt` · `evidence/v07_rate_limiting.secure.txt` (429).
- **Remediación real** (`app/fleetsec/ratelimit.py`): contadores por IP (o prefijo /64 en IPv6) y por cuenta en Redis mediante script Lua atómico, respuesta 429 con `Retry-After`, y falla cerrado (503) si Redis no responde.
- **Antes** (`lab/vulnerable/app/main.py`, `login`) **y después:**

  ```python
  # antes
  # consulta la contraseña sin contar los intentos
  cur.execute("SELECT id,role FROM users WHERE email=%s AND password=%s", …)
  # después
  espera = limiter.reserve(ip, cuenta)   # antes de comprobar la contraseña; si supera el límite, 429
  ```

- **Prueba:** `tests/security/test_v07_rate_limit.py`.

## V-08 · Logging de PII — CWE-359 / Ley 1581

- **CVSS v3.1:**
    - Referencia: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` = 7.5.
    - Contextual `CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N` = **4.4 (Medium)** (leer los logs exige acceso local privilegiado).
- **OWASP 2021:** A09 Security Logging and Monitoring Failures, por el origen. OWASP asigna CWE-359 a A01.
- **Impacto C/I/D:** C **alta** sobre datos personales; I y D nulas. **Ley 1581:** art. 4(g) seguridad, 4(h) confidencialidad y 17(d) conservación segura: cédula, teléfono, correo y contraseña en texto plano en los logs.
- **PoC:** `lab/exploits/v08_pii_logs.py` — tras un registro con datos marcados, se leen los logs del servicio atacado (`POC_LOG_CMD`), se comprueba **primero** que contienen el id del usuario recién creado y luego se buscan cédula, teléfono, correo y contraseña. Después se envían los mismos datos en una URL, que sí se registra.
- **Flujo legítimo comprobado:** el registro responde 201 y su id aparece en los logs del objetivo (si no, el resultado es ERROR, nunca BLOQUEADO).
- **Evidencia:** `evidence/v08_pii_logs.txt` · `evidence/v08_pii_logs.secure.txt` (el alta no registra PII, y la línea de la URL aparece con los valores redactados).
- **Remediación real** (`app/fleetsec/redaction.py`, `logging_config.py`): formateador en el manejador raíz, común a todos los niveles, que redacta tokens, cabeceras de autorización, credenciales en URL, correos, teléfonos y cédulas, en mensaje, argumentos y `query` (con decodificación múltiple). **Límite:** un nombre propio solo se oculta en la búsqueda de conductores o junto a una clave como `full_name`, si va entre comillas o como parámetro de la URL; en texto libre no se reconoce.
- **Antes** (`lab/vulnerable/app/main.py`, `register`) **y después:**

  ```python
  # antes
  log.info("register id=%s email=%s password=%s national_id=%s phone=%s role=%s", …)
  # después
  "event": redact(evento)                # JsonRedactingFormatter, en todos los niveles
  ```

- **Prueba:** `tests/security/test_v08_pii_logs.py`.

## V-09 · IDOR — CWE-639

- **CVSS v3.1:**
    - Referencia: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = 6.5.
    - Contextual, igual: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = **6.5 (Medium)** (requiere un token de conductor).
- **OWASP 2021:** A01 Broken Access Control.
- **Impacto C/I/D:** C **alta** (datos de otros titulares); I y D nulas. **Ley 1581:** art. 4(f) acceso restringido.
- **PoC:** `lab/exploits/v09_idor.py` — con el token de Ana, se pide un viaje que Beto sí puede leer.
- **Flujo legítimo comprobado:** Ana y Beto leen cada uno su propio viaje (200).
- **Evidencia:** `evidence/v09_idor.txt` · `evidence/v09_idor.secure.txt` (404).
- **Remediación real** (`app/fleetsec/repositories.py`): `trip_of()` filtra por `Trip.id == trip_id` **y** `Trip.owner_id == owner_id`.
- **Antes** (`lab/vulnerable/app/main.py`, `trip_detail`) **y después:**

  ```python
  # antes
  SELECT … FROM trips WHERE id=%s
  # después
  select(Trip).where(Trip.id == trip_id, Trip.owner_id == owner_id)
  ```

- **Prueba:** `tests/security/test_v09_idor.py`.

## V-10 · Credenciales embebidas — CWE-798

- **CVSS v3.1:**
    - Referencia: `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H` = 9.0 (solo se reproduce con AC:H y cambio de ámbito).
    - Contextual `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` = **9.1 (Critical)** (quien lee el código entra como administrador sin complejidad añadida; no se demostró cambio de ámbito ni pérdida de disponibilidad).
- **OWASP 2021:** A07 Identification and Authentication Failures.
- **Impacto C/I/D:** C e I **altas** (suplantación de admin y uso de credenciales de nube); D sin demostrar. **Ley 1581:** art. 4(g) seguridad y 17(d) conservación segura: la clave abre el acceso a los datos de cualquier titular.
- **PoC:** `lab/exploits/v10_hardcoded.py` — (1) la clave de firma tomada del **código fuente** firma un token de admin aceptado por el laboratorio, que rechaza con 401 el mismo token firmado con una clave inventada; (2) la credencial AWS del código firma llamadas a STS y S3 en moto. **Límite:** moto no valida credenciales, así que esta parte demuestra que la clave está expuesta, no que AWS la aceptaría. Gitleaks detecta las tres claves.
- **Flujo legítimo comprobado:** un token emitido por `/auth/login` accede a `/me` (200).
- **Evidencia:** `evidence/v10_hardcoded.txt` (token forjado aceptado; con clave inventada, 401) · `evidence/v10_hardcoded.secure.txt` (token forjado rechazado, 401).
- **Remediación real** (`app/fleetsec/config.py`): todos los secretos se leen del entorno como `SecretStr` sin valores por defecto; `jwt_signing_key` se valida (>= 32 bytes, no predecible) y la app **no arranca** si falta o es débil. Las credenciales AWS vienen del rol IAM de la tarea (bloque 03), nunca del código. **Se migra a variable de entorno, no a otro archivo del repo.**
- **Antes** (`lab/vulnerable/app/settings.py`) **y después:**

  ```python
  # antes
  HARDCODED_JWT_KEY = "<clave escrita en el código>"
  # después
  jwt_signing_key: SecretStr             # del entorno, obligatoria y validada al arrancar
  ```

- **Prueba:** `tests/security/test_v10_secrets.py`.

## Hallazgos adicionales

Cuatro fallos fuera de los diez tipos del enunciado, cada uno con PoC ejecutado. X-01 y
X-02 atacan rutas que no existen en la versión corregida: son **N/A (superficie
eliminada)** y no se cuentan como bloqueados.

## X-01 · Inyección de comandos — CWE-78

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = **8.8 (High)**.
- **OWASP 2021:** A03 Injection.
- **Impacto C/I/D:** C, I y D **altas**: ejecución de comandos en el servidor. **Ley 1581:** art. 4(g) seguridad.
- **PoC:** `lab/exploits/x01_cmd_injection.py` — `GET /lab/ping?host=127.0.0.1 || id` devuelve la salida de `id`. La imagen no incluye `ping`; la inyección no depende de él.
- **Evidencia:** `evidence/x01_cmd_injection.txt` · `evidence/x01_cmd_injection.secure.txt` (404).
- **Remediación real:** se elimina la función, que el negocio no necesita. Si hiciera falta, se invocaría sin intérprete: lista de argumentos, `shell=False` y destino validado.
- **Prueba:** el PoC exige 404 en la versión corregida.

## X-02 · Deserialización insegura — CWE-502

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = **8.8 (High)**.
- **OWASP 2021:** A08 Software and Data Integrity Failures.
- **Impacto C/I/D:** C, I y D **altas**: ejecución de código al leer el objeto. **Ley 1581:** art. 4(g) seguridad.
- **PoC:** `lab/exploits/x02_insecure_deser.py` — `POST /lab/restore` con un `pickle` cuyo `__reduce__` ejecuta `id`.
- **Evidencia:** `evidence/x02_insecure_deser.txt` · `evidence/x02_insecure_deser.secure.txt` (404).
- **Remediación real:** se elimina la función. La API solo acepta JSON o XML validados contra un esquema; ningún formato que pueda ejecutar código.
- **Prueba:** el PoC exige 404 en la versión corregida.

## X-03 · Autorización ausente — CWE-862

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = **6.5 (Medium)** (requiere un token de conductor).
- **OWASP 2021:** A01 Broken Access Control.
- **Impacto C/I/D:** C **alta** (un conductor lista correo, cédula y teléfono de todos); I y D nulas. **Ley 1581:** art. 4(f) acceso restringido.
- **PoC:** `lab/exploits/x03_broken_authz.py` — `GET /admin/users` con el token de Ana. Flujo legítimo: un administrador obtiene la lista (200).
- **Evidencia:** `evidence/x03_broken_authz.txt` · `evidence/x03_broken_authz.secure.txt` (403).
- **Remediación real:** `app/fleetsec/deps.py` exige el rol de administrador, leído de la base de datos y no del token.
- **Prueba:** `tests/security/test_v09_idor.py`.

## X-04 · CORS permisivo — CWE-942

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` = **3.1 (Low)**.
- **OWASP 2021:** A05 Security Misconfiguration.
- **Impacto C/I/D:** C **baja**; I y D nulas. La sesión viaja en la cabecera `Authorization`, que el navegador no adjunta por su cuenta: un sitio ajeno necesitaría ya el token. Con sesión en cookies sería grave. **Ley 1581:** art. 4(f) acceso restringido.
- **PoC:** `lab/exploits/x04_cors.py` — `OPTIONS /me` con `Origin: https://evil.example` refleja el origen y admite credenciales. Demuestra la mala configuración, no un robo de datos.
- **Evidencia:** `evidence/x04_cors.txt` · `evidence/x04_cors.secure.txt` (sin cabeceras CORS).
- **Remediación real:** la API no emite cabeceras CORS. Si un cliente web las necesitara, irían con una lista exacta de orígenes.
- **Prueba:** `tests/security/test_v10_secrets.py`, `test_cors_cerrado`.


# Mapa de superficie de ataque

| Endpoint | Método | Autenticación | Rol | Estado en versión corregida |
|----------|--------|---------------|-----|----------------------|
| `/health` | GET | No | — | OK |
| `/openapi.json` | GET | No | — | Pública a propósito: la usa el DAST |
| `/docs` | GET | No | — | Solo en el laboratorio; en la versión corregida no existe |
| `/auth/register` | POST | No (público) | — | Corregido (V-05) |
| `/auth/login` | POST | No (público) | — | Corregido (V-07, V-08) |
| `/me` | GET | Bearer | cualquiera | Corregido (V-02) |
| `/drivers/search` | GET | Bearer | cualquiera | Corregido (V-01) |
| `/vehicles` | GET | Bearer | cualquiera | OK |
| `/trips` | GET | Bearer | cualquiera | OK |
| `/trips/{id}` | GET | Bearer | propietario | Corregido (V-09) |
| `/trips/import` | POST | Bearer | cualquiera | Corregido (V-04) |
| `/documents` | GET | Bearer | propietario/común | Corregido (V-06) |
| `/webhooks/test` | POST | Bearer | cualquiera | Corregido (V-03) |
| `/admin/users` | GET | Bearer | **admin** | Corregido (X-03) |
| `/lab/ping` | GET | Bearer | — | No existe (X-01) |
| `/lab/restore` | POST | Bearer | — | No existe (X-02) |
| `/lab/aws-whoami` | GET | Bearer | — | No existe (demo V-10) |

Credenciales embebidas (V-10) y CORS (X-04) son transversales a toda la superficie.

# Estado de la remediación (verificado)

Las diez vulnerabilidades del enunciado y dos adicionales (X-03 y X-04) están
remediadas en `app/`. Las funciones de X-01 y X-02 se eliminaron. Se comprueba con
dos tipos de prueba:

- **Unitaria:** `make test` — 356 pruebas en verde (incluye `tests/security/`).
- **De extremo a extremo (2026-12-29):**
  - Copia vulnerable -> **14/14 EXPLOTADO** (`evidence/lab.md`).
  - Versión corregida -> **12/14 BLOQUEADO + 2 N/A, 0 ERROR** (`evidence/secure.md`).

Los doce hallazgos remediados cumplen el criterio del enunciado: (1) payload malicioso -> rechazo y
(2) flujo legítimo -> OK, con evidencia en ambos sentidos. En X-01 y X-02 no hay flujo
legítimo que comprobar, porque la función no existe.

# Nota sobre detección de secretos

Gitleaks detecta los tres secretos **deliberados** de V-10 en
`lab/vulnerable/app/settings.py`: los dos de AWS con sus reglas públicas
(`aws-access-token` y `generic-api-key`) y la clave JWT con una regla propia
(`fleetsec-jwt-signing-key`), porque las públicas no la reconocen. Están registrados por huella exacta en `lab/.gitleaksignore` —no por
carpeta—, de modo que un secreto detectado en otra línea o archivo seguiría fallando. Con esas tres
huellas registradas, el escaneo del repositorio queda limpio.
