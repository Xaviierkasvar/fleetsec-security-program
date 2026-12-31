# Pipeline de seguridad

`.github/workflows/security.yml` se ejecuta en cada PR, en cada push a `main` y a diario. Un único job, `security-gate`, resume el resultado: falla si cualquier otro falla, se cancela o se omite sin un motivo previsto.

> **Bloquea la fusión.** Desde el 2026-12-28, el ruleset de `main` exige `security-gate` y `break-glass/aprobaciones` en verde, una aprobación y la revisión de CODEOWNERS. Nadie puede omitirlo: la lista de excepciones está vacía. Quien administra el repositorio sí puede [cambiar el ruleset](#activación).

```
changes ─┬─ sast-lab, sca, tests, detection, iac ───────────────┐
         ├─ sast ─────────────────────────┐                     │
         └─ build (imagen + SBOM) ─┬─ dast ─┴─ issues (en main) ├─► security-gate
                                   └─ image                     │
secrets, policy, gates-tests, exenciones ───────────────────────┘
```

## Gates

| Job | Bloquea | En local |
|---|---|---|
| `secrets` | Secretos en el historial de todas las ramas y en el árbol, o un historial que no se pudo leer entero. Comprueba además que las claves conocidas del laboratorio se siguen detectando y nunca tuvieron otro valor | `security/tools/secretos.sh` |
| `gates-tests` | Pruebas de los gates y de las reglas de Semgrep | `security/tools/pruebas.sh` |
| `policy` | Supresiones no válidas, archivos de configuración que relajan una herramienta, imágenes sin versión y digest, `actionlint`, `shellcheck`, `zizmor` | `security/tools/politica.sh` |
| `sast` | CRITICAL o HIGH en `app/`, un archivo de Git sin analizar o ninguno analizado | `security/semgrep/run.sh app` |
| `sast-lab` | Que se deje de detectar alguna falla de `semgrep/lab-expected.yaml` | `security/semgrep/run.sh lab` |
| `sca` | CVSS v3 ≥ 8.0 en dependencias directas y ≥ 9.0 en indirectas | `security/tools/sca.sh dependencias` |
| `iac` | `fmt`, `validate`, `plan`, `terraform test`, mutaciones y cualquier fallo de Checkov, incluido 22 o 3389 abiertos a Internet | `infra/scripts/init.sh && security/tools/iac.sh` |
| `build` | Imagen que no construye, o SBOM CycloneDX no válido o incompleto | `security/tools/sca.sh sbom <imagen.tar>` |
| `image` | Vulnerabilidades CRITICAL, y HIGH con corrección publicada | `security/tools/sca.sh imagen <imagen.tar>` |
| `dast` | Alertas High de ZAP, cobertura menor del 80 % o escaneo cortado por tiempo | `security/zap/run.sh` |
| `tests`, `detection` | Pruebas de `app/` y de las reglas Sigma | `tests/run.sh`, `detection/tests/run.sh` |

Los comandos locales necesitan Docker, uv y jq; `iac`, también Terraform. El tar se obtiene con `docker buildx build -t fleetsec-app:local -o type=docker,dest=app.tar app`. Los informes quedan en `reports/security/`.

## Evidencia de que cada gate bloquea

Un PR por gate con un fallo deliberado, todos cerrados sin fusionar. En los siete, `security-gate` terminó en rojo.

| Gate | PR | Fallo introducido | Motivo del bloqueo |
|---|---|---|---|
| `sast` | [14](https://github.com/Xaviierkasvar/fleetsec-security-program/pull/14), [ejecución](https://github.com/Xaviierkasvar/fleetsec-security-program/actions/runs/52235788710) | Consulta SQL con el texto del usuario interpolado | `sql-interpolado`, regla propia, y `avoid-sqlalchemy-text` |
| `sca` | [15](https://github.com/Xaviierkasvar/fleetsec-security-program/pull/15), [ejecución](https://github.com/Xaviierkasvar/fleetsec-security-program/actions/runs/52235792680) | `django==4.0.3` como dependencia directa | CVE-2022-28346 y otras, CVSS v3 9,8 |
| `image` | [16](https://github.com/Xaviierkasvar/fleetsec-security-program/pull/16), [ejecución](https://github.com/Xaviierkasvar/fleetsec-security-program/actions/runs/52235795772) | Imagen base `python:3.13.0-slim-bookworm` | CVE con corrección publicada en `apt`, `gpgv` y `libc-bin`, entre otros |
| `iac` | [17](https://github.com/Xaviierkasvar/fleetsec-security-program/pull/17), [ejecución](https://github.com/Xaviierkasvar/fleetsec-security-program/actions/runs/52235799911) | 22 y 3389 abiertos a `0.0.0.0/0` | CKV_AWS_24, CKV_AWS_25 y CKV_FLEETSEC_1, regla propia |
| `policy` | [18](https://github.com/Xaviierkasvar/fleetsec-security-program/pull/18), [ejecución](https://github.com/Xaviierkasvar/fleetsec-security-program/actions/runs/52235802922) | `redis:latest` en Compose | Imagen sin versión ni digest |
| `dast` | [19](https://github.com/Xaviierkasvar/fleetsec-security-program/pull/19), [ejecución](https://github.com/Xaviierkasvar/fleetsec-security-program/actions/runs/52235806119) | `GET /documents` sin validar el nombre | Path Traversal, alerta High |
| `secrets` | [20](https://github.com/Xaviierkasvar/fleetsec-security-program/pull/20), [ejecución](https://github.com/Xaviierkasvar/fleetsec-security-program/actions/runs/52236502628) | Clave de firma JWT en el código | `fleetsec-jwt-signing-key`, regla propia |

En los PR 14 y 19 también fallaron las pruebas de la aplicación, ZAP detectó la inyección SQL del 14 e `image` bloqueó el Django del 15. El registro del 17 no nombra las reglas de Checkov, porque es anterior a la corrección de `iac.sh`: están en su artefacto `iac`, que GitHub conserva 30 días. El hook local rechazó el commit del 20; se omitió solo en ese commit para probar el gate de GitHub. El camino de los MEDIUM se comprobó en `main`: abrió el Issue [13](https://github.com/Xaviierkasvar/fleetsec-security-program/issues/13), un falso positivo de Semgrep sobre un mensaje de registro que no contenía el token. Se corrigió cambiando el mensaje.

Break-glass no tiene prueba de extremo a extremo: necesita dos personas distintas.

## Equivalencia de severidades

| Gate | Semgrep | ZAP | Trivy (imagen) | Efecto |
|---|---|---|---|---|
| CRITICAL | `CRITICAL` o un valor desconocido | No existe | `CRITICAL` | Bloquea |
| HIGH | `ERROR`, `HIGH`, o cualquiera con impacto y probabilidad `HIGH` | `High`, su máximo | `HIGH` | Bloquea en Semgrep y ZAP; en la imagen, solo si tiene corrección |
| MEDIUM | `WARNING`, `MEDIUM` | `Medium` | `MEDIUM` | Se informa y abre un Issue en `main`, salvo en la imagen |
| LOW | `INFO`, `LOW` | `Low`, `Informational` | `LOW` | Se informa |

Del ruleset público de Semgrep solo cuentan las reglas de categoría `security`.

**SCA.** El gate usa la puntuación CVSS v3 más alta entre las fuentes de Trivy, no su severidad: pueden no coincidir. Sin CVSS v3 decide por severidad: bloquea HIGH, CRITICAL y UNKNOWN en directas, y CRITICAL y UNKNOWN en indirectas. Trivy obtiene la relación directa o indirecta de `uv.lock`, y el gate la contrasta con `pyproject.toml`. Si no se conoce, como en `requirements.txt`, aplica el umbral de las directas. Trivy no incluye los grupos de desarrollo de `uv.lock`. Lo que queda por debajo del umbral se informa, sin abrir Issue.

**Imagen.** Desviación deliberada de «HIGH bloquea»: un HIGH sin corrección publicada solo se informa. El 2026-12-28 había 36 hallazgos HIGH, de 15 CVE: todos en paquetes de Debian 13 y ninguno con corrección publicada. Bloquearlos pararía toda entrega sin que nadie pudiera resolverlo. En cuanto alguno la tenga, el gate bloquea hasta actualizar la imagen base.

Trivy clasifica los paquetes de Debian con la severidad que les da Debian, y otros escáneres no coinciden: ECR marcó como CRITICAL dos CVE de Perl que Trivy daba por MEDIUM. Por eso el gate también avisa, sin bloquear, de los paquetes con vulnerabilidades sin severidad asignada. Perl se retiró de la imagen.

**Issues.** Los MEDIUM de Semgrep y ZAP abren un Issue `security/medium`, uno por regla y archivo en Semgrep y uno por regla en ZAP. No se duplica el abierto, se reabre el resuelto si reaparece y se respeta el cerrado como no planificado.

## Reglas propias de Semgrep

`jwt-algoritmos-no-fijos`, `sql-interpolado`, `pii-en-logs` y `xml-inseguro`, cada una con casos positivos y negativos. El ruleset público se fija por commit en `semgrep/ruleset.lock` y se descarga al ejecutar, porque su licencia limita la redistribución. Dependabot no lo actualiza: hay que hacerlo a mano.

**Alcance.** Semgrep analiza `app/`, los gates y los scripts de `infra/` y `ir/`. Quedan fuera las pruebas y los PoC de `lab/exploits/`, que construyen ataques a propósito, y `lab/vulnerable/`, que se analiza aparte en `sast-lab`. Tampoco se analizan `docs/vapt/cvss_scores.py` ni las políticas de `infra/checkov/`. `sca` tampoco incluye `lab/`.

SAST no ve todas las fallas del laboratorio. `lab-expected.yaml` declara siete que no detecta, el motivo y qué control las cubre.

## Supresiones

`suppressions.yaml` es la única vía para aceptar un hallazgo. Exige regla, ámbito exacto, razón, fecha, responsable y vencimiento, con 180 días como máximo. Al vencer deja de aplicar y además falla `policy`.

**En un PR se aplican las supresiones de `main`.** Una nueva se fusiona primero, en su propio PR, y después el código que la necesita. Mientras tanto `policy` avisa de que no se usa, sin bloquear.

- `nosemgrep`, `checkov:skip`, `trivy:ignore`, `zizmor: ignore` y `.gitleaksignore` necesitan su entrada; `checkov:skip`, también el motivo en línea.
- Un `nosemgrep` no silencia nada por sí mismo: Semgrep se ejecuta con `--disable-nosem`.
- `gitleaks:allow`, `trivy.yaml`, `.trivyignore`, `.semgrepignore` y demás archivos que las herramientas cargan solas se rechazan. `.gitleaks.toml` no admite allowlists, e `infra/.checkov.yaml` debe coincidir con la configuración aprobada.

Para saltar un gate con urgencia, ver [break-glass](break-glass/README.md).

## DAST

El entorno de staging es efímero: ZAP escanea la misma imagen que analiza `image`, levantada con Compose en el runner junto a PostgreSQL y Redis, y destruida al terminar. El token se obtiene con un login real, se enmascara y llega a ZAP por una variable de entorno; si apareciera en un informe, el job falla y lo borra.

- **Usuario:** administrador, el único rol que llega a todas las operaciones. Los accesos entre usuarios los cubren las pruebas, no ZAP.
- **Cobertura:** sale del access log de la aplicación, no de las URL que ZAP conoce. Una operación cuenta si recibió una petición desde la IP de ZAP y la respuesta no fue solo 429, ni 401 o 403 en rutas autenticadas.
- **Límite de login:** sigue activo, con 100 intentos en lugar de 5. Con el valor normal casi todo el escaneo de `/auth/login` recibiría 429 sin llegar a su lógica. Al terminar se comprueba que sigue bloqueando.
- **Límite de tiempo:** 3 minutos de escaneo activo. Si se agotan, el gate bloquea, porque ZAP termina con éxito aunque no haya acabado.

## Seguridad del pipeline

- Actions fijadas por SHA e imágenes por digest. No se usan `trivy-action` ni `setup-trivy`, comprometidas en marzo de 2026 (CVE-2026-33634).
- Permisos mínimos por job, sin credenciales persistidas ni `pull_request_target`. Los datos del evento entran por variables de entorno, nunca interpolados en un script.
- `tools/compose.yml` reúne las versiones de las herramientas para que Dependabot las actualice. Terraform y `ruleset.lock` se actualizan a mano.
- En un PR, los scripts, las reglas, las supresiones y las solicitudes de break-glass salen de `main`. Las pruebas de los gates y de las reglas, y `sast-lab`, usan la versión del PR, en jobs sin ningún otro gate y sin compartir caché con ellos.
- `dast` toma de `main` también Compose y las contraseñas de prueba: del PR solo ejecuta la imagen, en su contenedor. Una variable, un servicio o un cambio de `app/db-init` se fusionan antes que el código que los necesita.
- Las cachés quedan fuera del repositorio. Se rechaza todo archivo en `.main` o `reports/`, con los que un PR podría aportar una base de vulnerabilidades falsa u ocultar código.
- **Límites de Gitleaks:** no revisa mensajes de commit, archivos en UTF-16, etiquetas, nombres de archivo ni archivos comprimidos, y su configuración por defecto omite imágenes, `node_modules` y otros formatos. Las contraseñas de BD y claves JWT sin comillas solo se reconocen por su nombre en archivos de configuración (`.env`, YAML, Dockerfile y similares) y con 8 caracteres o más; en otros archivos depende de la entropía. Tampoco se reconocen `ENV CLAVE valor` sin `=`, los argumentos en línea (`docker run -e`, `PGPASSWORD=… psql`), el YAML en una sola línea ni los pares `name:`/`value:`, los valores que empiezan por `/` o llevan `$` o paréntesis, `DB_PASS` ni los `.toml` sin comillas.
- **Límite:** el archivo del workflow sí es el del PR, así que un cambio en `.github/` puede saltarse los gates. También salen del PR los scripts y la política de Checkov de `infra/`. Lo cubre la revisión obligatoria de CODEOWNERS, que solo es independiente si la hace otra persona.

### Cambiar el pipeline

Como el gate de un PR es el de `main`, algunos cambios van en dos PR:

- **Quitar o renombrar un job:** primero se retira de `JOBS` en `gates/fleetsec_gates/final.py`; después, del workflow.
- **Añadir un job:** primero el workflow, después `JOBS`.
- **Cambiar un umbral o una regla:** se aplica a partir del PR siguiente.
- **Actualizar `uv` o PostgreSQL:** en todos los archivos a la vez, y con `uv`, también su suma SHA-256. Una prueba falla si las versiones difieren, así que un PR de Dependabot que cambie solo uno termina en rojo.

## Activación

Se completó el 2026-12-28. Para repetirla en otro repositorio, en este orden:

1. Fusionar `app/`, `lab/` e `infra/` antes o a la vez que el pipeline: sus gates los necesitan.
2. Comprobar que la ejecución en `main` termina con `security-gate` en verde.
3. Abrir un PR de prueba y comprobar que recibe `security-gate` y el estado `break-glass/aprobaciones`. Este segundo no aparece en el PR que introduce el pipeline, porque `workflow_run` solo funciona desde `main`.
4. En el ruleset de `main`, hacer obligatorios ambos, con GitHub Actions como origen.
5. Activar la revisión obligatoria de CODEOWNERS.
6. Los PR abiertos desde antes necesitan un commit nuevo para recibir los dos resultados.

Para ver las reglas vigentes: `gh api repos/Xaviierkasvar/fleetsec-security-program/rules/branches/main`.

El ruleset también exige resolver los hilos de revisión y retira las aprobaciones cuando llega un commit nuevo. **Límite:** no exige que la rama esté al día con `main`, así que un PR puede fusionarse con un resultado obtenido con los gates anteriores. La ejecución posterior en `main` lo detecta, pero ya después de fusionar.

**Efecto de CODEOWNERS en los PR.** Los abre `Xaviierkasvar`, que no puede aprobar los suyos. `fcasti10` también es dueño y tiene permiso de escritura, así que su aprobación basta y `main` no queda bloqueada. Si perdiera ese permiso o saliera de CODEOWNERS, ningún PR de `Xaviierkasvar` podría fusionarse. Ambas cuentas son de la misma persona: el paso 5 evita cambios sin aprobar, pero no aporta una revisión independiente.

## Rendimiento

- Los jobs independientes corren en paralelo y un push nuevo cancela el análisis anterior del PR.
- En un PR, Semgrep analiza solo los archivos modificados de su alcance; al trabajar archivo a archivo, el resultado sobre ellos es el mismo. `iac`, `build`, `image`, `dast`, `tests` y `sast-lab` se omiten si no cambió lo que analizan.
- En `main`, a diario y cuando cambia `.github/` o `security/`, se ejecuta todo.
- Se guardan en caché los proveedores de Terraform y las capas de la imagen. La base de Trivy, el ruleset de Semgrep y los paquetes de uv se descargan siempre: un job con código del PR podría escribir en su caché y alterar el gate que la restaura.

Objetivo: 15 minutos como máximo. Los límites de tiempo del camino más largo (`changes`, `build`, `dast`, `issues`, `security-gate`) suman 15, y una prueba lo comprueba. No incluyen la espera por un runner.

| Paso | Local (s) | Actions (s) |
|---|---|---|
| `secrets` | 1,2 | 15 |
| `sast` (reglas + `app/`) | 14,1 | 49 |
| `sast-lab` | 9,4 | 46 |
| `sca` | 0,7 | 27 |
| `tests` | 20,0 | 49 |
| `detection` | 1,4 | 14 |
| `iac` | 41,0 | 94 |
| `build`, solo SBOM | 1,9 | 33 |
| `image` | 0,6 | 28 |
| `dast` | 60,4 | 108 |
| **Total del workflow** | no aplica | **202** (3 min 22 s) |

Medidas locales del 2026-12-27, una ejecución por paso, con imágenes, base de Trivy y proveedores ya descargados. Las de Actions son del 2026-12-28, duración completa de cada job con las cachés disponibles, en la [ejecución 52230725804](https://github.com/Xaviierkasvar/fleetsec-security-program/actions/runs/52230725804). Desde entonces, las pruebas de los gates y de las reglas van en su propio job, en paralelo.
