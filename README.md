# Programa de seguridad FleetSec

[![security](https://github.com/Xaviierkasvar/fleetsec-security-program/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/Xaviierkasvar/fleetsec-security-program/actions/workflows/security.yml)

Prueba técnica de Ingeniero de Ciberseguridad para Simon Movilidad. FleetSec S.A.S. es un caso ficticio: opera la telemetría de más de 60.000 vehículos, trata datos personales bajo la Ley 1581 y acaba de sufrir una intrusión en AWS.

El repositorio contiene una API segura, su gemela vulnerable, un pipeline que bloquea fallos, la infraestructura AWS en Terraform y la respuesta al incidente. **Todos los datos, usuarios y credenciales son ficticios.**

**Video de sustentación:** [YouTube, no listado, 7:27](https://youtu.be/Q51VDDyB7-4). Muestra la arquitectura, el pipeline y dos vulnerabilidades explotadas y corregidas. La respuesta al incidente está en [ir/](ir/).

## Contenido

1. [Entregables y resultados](#entregables-y-resultados)
2. [Puesta en marcha](#puesta-en-marcha)
3. [Estado actual y objetivo de seguridad](#estado-actual-y-objetivo-de-seguridad)
4. [Cumplimiento](#cumplimiento)
5. [Decisiones de arquitectura](#decisiones-de-arquitectura)
6. [Cómo se trabajó](#cómo-se-trabajó)
7. [Reporte de IA](#reporte-de-ia)
8. [Desafíos y próximos pasos](#desafíos-y-próximos-pasos)

## Entregables y resultados

| # | Entregable | Resultado | Dónde |
|---|---|---|---|
| 01 | Pipeline DevSecOps | Todos los controles activos y obligatorios para fusionar. La ejecución más larga hasta el 2026-12-28 duró 4 min 7 s, con un límite de 15. ZAP cubre 12 de 12 operaciones | [security/](security/README.md) |
| 02 | VAPT y remediación | 10 de 10 tipos explotados y corregidos, cada uno con prueba de ataque y de uso legítimo | [Informe en PDF](docs/vapt/informe-vapt.pdf) · [lab/](lab/README.md) |
| 03 | Hardening de AWS | Plan de 458 recursos sin errores. Checkov: 420 aprobados, 0 fallos y 100 omisiones con motivo. Una versión reducida, de 206 recursos, se desplegó en AWS, se verificó y [se eliminó](infra/evidence/aws-demo/destroy.txt). Sus siete claves están en espera de borrado, sin costo, hasta el 2027-01-05 | [infra/](infra/README.md) |
| 04 | Detección y respuesta | 5 reglas Sigma ejecutadas contra eventos de prueba y playbook ensayado en un AWS simulado: 41 comprobaciones ejecutadas y 5 solo de sintaxis | [detection/](detection/README.md) · [ir/](ir/README.md) |
| 05 | Documentación | Este README, 9 ADR y la [bitácora de IA](docs/ia/bitacora.md) | [docs/](docs/) |
| Bonus | Entorno en un comando | `make up` levanta la API segura y el laboratorio | [Puesta en marcha](#puesta-en-marcha) |
| Bonus | Hallazgos adicionales | 4 más: inyección de comandos, deserialización insegura, autorización ausente y CORS abierto | [Informe](docs/vapt/informe-vapt.md#hallazgos-adicionales) |

La prueba de que los controles bloquean son [siete PR con un fallo deliberado](security/README.md#evidencia-de-que-cada-gate-bloquea), uno por cada control de seguridad principal.

### Dónde está cada requisito

| Requisito | Ubicación |
|---|---|
| Reglas Semgrep propias (4) | [security/semgrep/rules/](security/semgrep/rules/) |
| Umbrales, supresiones y optimizaciones del pipeline | [security/README.md](security/README.md) |
| SBOM CycloneDX | Artefacto `sbom` de cada [ejecución que construye la imagen](https://github.com/Xaviierkasvar/fleetsec-security-program/actions/workflows/security.yml) |
| Break-glass | [security/break-glass/](security/break-glass/README.md) |
| Fichas con CVSS, OWASP, CWE, impacto y remediación | [Informe VAPT](docs/vapt/informe-vapt.md) |
| PoC y su evidencia | [lab/exploits/](lab/exploits/) |
| Salidas de `terraform validate`, `plan` y Checkov | [infra/evidence/](infra/evidence/) |
| WAF: COUNT o BLOCK por regla, geo-restricción y VPN | [infra/README.md](infra/README.md#waf) |
| IOC enriquecidos y Threat Intel Set | [ir/iocs.md](ir/iocs.md) · [ir/threat-intel/](ir/threat-intel/README.md) |
| Playbook con comandos AWS CLI y rollback | [ir/playbook.md](ir/playbook.md) |
| MITRE ATT&CK v14, RCA y plan P1/P2/P3 | [attack-mapping](ir/attack-mapping.md) · [rca](ir/rca.md) · [plan](ir/plan-remediacion.md) |
| Resumen para la Dirección | [ir/resumen-ceo.md](ir/resumen-ceo.md) |

## Puesta en marcha

### Requisitos

Linux, o WSL 2 en Windows. No hace falta cuenta de AWS.

| Herramienta | Para qué |
|---|---|
| Docker con Compose v2, `git`, `make`, `openssl`, `curl` y `jq` | Todo |
| [uv](https://docs.astral.sh/uv/) | PoC, reglas Sigma y controles del pipeline. Descarga Python 3.13 si falta |
| Python 3 | Infraestructura, ensayo del playbook y prueba de los hooks |
| Terraform 1.17 | Solo infraestructura |
| AWS CLI v2 | Solo el ensayo del playbook |
| [pre-commit](https://pre-commit.com/) y [Gitleaks](https://github.com/gitleaks/gitleaks) 8.30 | Solo para contribuir y para `make test-hooks` |

### Levantar el entorno

> El laboratorio es vulnerable a propósito e incluye ejecución remota de comandos. Escucha solo en `127.0.0.1`. Ejecútalo en un equipo local, nunca en una máquina de nube, y ciérralo con `make down`.

```bash
git clone https://github.com/Xaviierkasvar/fleetsec-security-program.git
cd fleetsec-security-program
make up   # crea .env con contraseñas aleatorias, construye y levanta todo
```

Termina cuando todo está sano. No hay que editar nada: si `.env` ya existe, lo conserva.

| Servicio | Dirección |
|---|---|
| API segura. No publica documentación interactiva, a propósito | http://localhost:8000 · [especificación](http://localhost:8000/openapi.json) |
| Gemela vulnerable, con documentación interactiva | http://localhost:8001/docs |

Para comprobar que funciona, inicia sesión y consulta tu perfil:

```bash
token=$(set -a; . ./.env; curl -s http://localhost:8000/auth/login -H 'Content-Type: application/json' \
  -d "{\"email\":\"ana@fleetsec.example\",\"password\":\"$SEED_USER_PASSWORD\"}" | jq -r .access_token)
curl -s http://localhost:8000/me -H "Authorization: Bearer $token"
```

La cuenta `admin@fleetsec.example` usa la contraseña `SEED_ADMIN_PASSWORD`. En el laboratorio, las contraseñas son `LAB_SEED_USER_PASSWORD` y `LAB_SEED_ADMIN_PASSWORD`.

### Atacar y comprobar la corrección

```bash
make exploits          # contra el laboratorio: 14 de 14 EXPLOTADO
make exploits-secure   # los mismos ataques contra la API segura: 12 BLOQUEADO y 2 N/A
make down              # detiene todo y borra los datos
```

Los dos N/A atacan rutas que solo existen en el laboratorio. Cada ejecución actualiza la evidencia versionada en `lab/exploits/evidence/`, y `make iac` la de `infra/evidence/`: `git status` mostrará esos cambios. Los ataques necesitan salida a Internet para un caso legítimo, una consulta a `example.com`.

### Ejecutar los controles

Cada comando crea sus propios contenedores; no hace falta detener el entorno:

| Comando | Qué hace |
|---|---|
| `make verify` | Todos los siguientes, hasta `ir-rehearsal`. No analiza la imagen ni genera el SBOM: [cómo hacerlo](security/README.md#gates) |
| `make test` | Pruebas de la API contra PostgreSQL y Redis reales |
| `make secrets` | Gitleaks sobre el historial y el árbol |
| `make gates` | Pruebas del pipeline, supresiones e imágenes sin versión fija |
| `make semgrep` | Análisis de `app/` y de los scripts propios, y comprobación de que las reglas detectan los fallos de `lab/` |
| `make sca` | Vulnerabilidades en dependencias |
| `make dast` | ZAP con sesión de administrador |
| `make iac` | Terraform, sus pruebas y Checkov |
| `make sigma` | Reglas Sigma contra eventos sintéticos |
| `make ir-rehearsal` | Playbook contra un AWS simulado |
| `make hooks` | Instala los controles previos al commit |
| `make test-hooks` | Comprueba que esos controles rechazan secretos y mensajes no válidos |

`make` sin argumentos lista todos los comandos.

### Desplegar en AWS (opcional)

[infra/README.md](infra/README.md#despliegue-de-demostración) explica el despliegue desechable. Cuesta unos 0,24 USD por hora, más unos 3,7 USD estimados por sesión, entre crearlo y destruirlo.

En AWS no hay datos de ejemplo ni usuario administrador: `/auth/register` solo crea conductores. Dar el rol `admin` exige una tarea puntual con la credencial maestra de la base de datos, que este repositorio no incluye.

## Estado actual y objetivo de seguridad

«Estado actual» es la situación de FleetSec que se deduce del enunciado y del incidente. «Objetivo» es lo que define este repositorio. En el diagrama del estado actual, la flecha continua es lo que consta en la línea de tiempo; la discontinua, una inferencia. No consta qué identidad ejecutó las acciones posteriores al acceso inicial.

### Estado actual

```mermaid
flowchart LR
  AT[Atacante desde Tor] -->|"credencial válida"| INI[Usuario IAM<br/>sin identificar]
  INI -.->|"se crea acceso a consola y se adjunta AdministratorAccess"| SVC[svc-monitoring]
  SVC -.->|"387 lecturas en 8 min"| S3[(S3 con datos<br/>de conductores)]
  SVC -.->|"12 descifrados"| KMS[prod-data-key]
  SVC -.->|"registra una imagen externa;<br/>ejecución sin confirmar"| ECS[ECS producción]
  SVC -.->|"DeleteTrail, bloqueado por SCP"| CT[CloudTrail]
  S3 -.->|"volumen equivalente"| HOST[Host interno 10.0.2.45]
  HOST -->|"49 GB por el puerto 443"| AT
  EC2[Instancia EC2] -->|"exfiltración por DNS"| EXT[Destino sin identificar]
  GD[GuardDuty detecta en T+00:00] -->|"la alerta llega en T+02:00"| EQ[Equipo de respuesta]
```

### Objetivo

```mermaid
flowchart TB
  subgraph DEV[Desarrollo]
    PR[Pull request] --> GATE["Secretos, SAST, SCA, IaC,<br/>imagen, DAST"]
    GATE -->|"security-gate en verde<br/>y una aprobación"| MAIN[main protegida]
  end
  subgraph AWS[AWS]
    CF[CloudFront y WAF] --> ALB[ALB y WAF]
    ALB --> APP["API en ECS<br/>sin salida a Internet"]
    APP -->|"TLS y token IAM"| DB[(RDS cifrada)]
    APP -.->|"endpoint privado, aún sin permisos"| ST[(S3 cifrado, sin acceso público)]
  end
  subgraph DET[Detección y respuesta]
    LOG["CloudTrail y Flow Logs<br/>en bucket inmutable"] --> AL["Alarmas y reglas Sigma<br/>sobre CloudTrail"]
    GD2["GuardDuty HIGH+<br/>e identidad MEDIUM"] --> AL
    AL --> PB[Avisos por SNS y playbook ensayado]
  end
  MAIN -.->|"despliegue manual"| APP
  AWS --> LOG
```

El detalle de red, cifrado y registro está en los [diagramas de infraestructura](infra/README.md#arquitectura).

| Aspecto | Estado actual | Objetivo en este repositorio | Qué falta para operar |
|---|---|---|---|
| Código | Sin programa de seguridad maduro | Ningún cambio llega a `main` con un control en rojo | Una segunda persona que revise |
| Identidad | En 22 minutos, `svc-monitoring` tenía permisos totales | Roles mínimos y SCP, asociada a la OU, que impide adjuntar `AdministratorAccess` | MFA obligatorio e IAM Identity Center |
| Salida de datos | 49 GB hacia Tor desde un host interno | Capa de aplicación sin ruta a Internet | DNS Firewall; proxy de salida si se activan los webhooks |
| Registros | Se bloqueó `DeleteTrail`, pero no consta el resto | Copia inmutable y SCP contra 30 acciones antiforenses | Un SIEM que ejecute las reglas Sigma |
| Alertas | El hallazgo de GuardDuty tardó dos horas en llegar al equipo. Un proveedor había avisado 48 horas antes | Avisos también para hallazgos de identidad MEDIUM | Una guardia que los atienda |
| Datos personales | Sin confirmar qué datos se expusieron | Cifrado con clave propia y registros con los datos personales enmascarados | Clasificación, retención y aviso a la SIC |

La última columna se desarrolla, en su mayor parte, en el [plan de remediación](ir/plan-remediacion.md).

## Cumplimiento

Doce controles representativos. La [tabla completa](infra/compliance.md) tiene 35: 31 PASS, 1 FAIL y 3 N/A.

**El estado evalúa la configuración como código, no una cuenta en operación.** PASS significa que lo demuestra el plan, una prueba o Checkov.

| Control | CIS AWS v1.4 | ISO 27001:2022 | Ley 1581 | Estado |
|---|---|---|---|---|
| Contraseñas de 14 caracteres | 1.8 | A.5.17 | Art. 4(g), 17(d) | PASS |
| Roles ECS sin comodines ni AdministratorAccess | 1.16 | A.5.15, A.8.2 | Art. 4(f), 4(h) | PASS |
| S3 cifrado con clave propia, salvo los access logs | 2.1.1 | A.8.24 | Art. 4(g), 17(d) | PASS |
| S3 sin acceso público | 2.1.5 | A.5.15, A.8.3 | Art. 4(f) | PASS |
| RDS cifrada con clave propia | 2.3.1 | A.8.24 | Art. 4(g), 17(d) | PASS |
| CloudTrail en todas las regiones | 3.1 | A.8.15 | Art. 17(d) | PASS |
| Rotación anual de claves KMS | 3.8 | A.8.24 | Art. 4(g) | PASS |
| Alarmas de root, IAM, CloudTrail, KMS y SG | 4.3, 4.4, 4.5, 4.7, 4.10 | A.8.16 | Art. 17(n) | PASS |
| 22 y 3389 cerrados a Internet | 5.2 | A.8.20 | Art. 4(g) | PASS |
| Root sin claves de acceso | 1.4 | A.8.2 | Art. 4(f) | N/A: depende de la cuenta |
| Security Hub ≥ 80 % | Transversal | A.5.36 | Art. 17(d) | N/A: no se puede medir sin una cuenta que lo admita |
| Copia de datos en otra región | Sin equivalente | A.8.14 | Art. 26 | FAIL: exige analizar antes la transferencia internacional |

## Decisiones de arquitectura

| ADR | Decisión |
|---|---|
| [0001](docs/adr/0001-app-propia-y-gemela-vulnerable.md) | Una API segura y una gemela vulnerable separada, en lugar de una app de terceros |
| [0002](docs/adr/0002-validacion-aws-sin-cuenta.md) | Validar la infraestructura sin cuenta de AWS |
| [0003](docs/adr/0003-integridad-de-la-cadena-de-suministro.md) | Fijar por hash las herramientas del pipeline |
| [0004](docs/adr/0004-buckets-de-registro-separados.md) | Separar los registros en cuatro buckets, porque AWS Config no escribe en uno inmutable |
| [0005](docs/adr/0005-capa-de-aplicacion-sin-salida-a-internet.md) | Dejar la capa de aplicación sin salida a Internet |
| [0006](docs/adr/0006-avisos-de-guardduty-por-debajo-de-high.md) | Avisar también de hallazgos de identidad MEDIUM: así empezó el incidente |
| [0007](docs/adr/0007-reglas-sigma-ejecutadas.md) | Probar las reglas Sigma ejecutándolas, no solo validando su sintaxis |
| [0008](docs/adr/0008-ip-del-cliente-tras-proxies.md) | Obtener la IP del cliente contando proxies de confianza |
| [0009](docs/adr/0009-despliegue-real-desechable.md) | Desplegar una versión reducida y desechable en AWS |

Las rutas, variables y formatos compartidos están en el [contrato técnico](docs/contrato-tecnico.md).

## Cómo se trabajó

- **Un PR por bloque**, con commits atómicos en formato Conventional Commits. Un hook valida el mensaje.
- **`main` está protegida:** exige los controles en verde, una aprobación y la revisión de un dueño del código. No admite push forzado ni excepciones. Los controles son obligatorios desde el PR 21; antes solo se exigía una aprobación.
- **Quién aprobó:** los PR se abren con `Xaviierkasvar` y se aprueban con `fcasti10`. **Ambas cuentas son de la misma persona.** Los PR 1 a 3 los aprobó en persona, y el agente de IA los fusionó con su autorización. Desde el PR 4, el agente también registró la aprobación con esa cuenta, con autorización expresa y después de una revisión hecha por otro agente. Los informes de esa revisión no están en GitHub; los errores principales que hallaron están en la [bitácora](docs/ia/bitacora.md). No equivale a la revisión de una segunda persona.
- **Break-glass no funciona todavía:** exige dos personas distintas de quien lo solicita, y no las hay. Se dejó bloqueado en lugar de simularlo.

## Reporte de IA

### Herramientas y tareas

Se usó **Claude Code**, con agentes especializados. Escribió la mayor parte del código y de la documentación, bajo dirección y con autorización humana para las acciones sensibles, como desplegar en AWS o cambiar las reglas de `main`.

| Tarea | Cómo se comprobó |
|---|---|
| Analizar el enunciado y planificar | Contraste con RIPEstat, Onionoo y la documentación de AWS y GitHub |
| API segura y pruebas por vulnerabilidad | Pruebas con PostgreSQL y Redis reales, y retirada de cada control para ver fallar su prueba |
| Laboratorio, PoC e informe VAPT | Los mismos ataques contra ambas versiones, con controles negativos |
| Terraform y tabla de cumplimiento | Plan, pruebas, mutaciones, Checkov y despliegue real |
| Reglas Sigma, playbook y RCA | Ejecución contra eventos sintéticos y ensayo en un AWS simulado |
| Pipeline | Ataques a los propios controles y siete PR con fallos deliberados |
| Revisión de los PR | Un agente distinto del que escribió el cambio, con el encargo de romperlo |

La [bitácora](docs/ia/bitacora.md) recoge los usos principales y los errores detectados.

### Un error de seguridad de la IA

**El control de secretos daba verde sin haber leído el historial.**

- **Qué generó la IA:** un script que ejecutaba Gitleaks sobre todas las ramas y confiaba en su código de salida. Terminaba en verde.
- **Por qué era grave:** si git emite un aviso, Gitleaks deja de leer y aun así devuelve 0. Bastaba una línea en `.gitattributes` para publicar una clave con el control en verde.
- **Cómo se detectó:** no se aceptó el verde como prueba. Se encargó una revisión independiente para atacar el control, y en una copia de trabajo apareció «0 commits scanned» junto a un resultado correcto.
- **Cómo se corrigió:** antes de fusionarlo en `main`. El [script](security/tools/secretos.sh) exige haber leído al menos los commits que añaden contenido, bloquea ante cualquier aviso de git y comprueba en cada ejecución que sigue detectando una clave conocida.
- **Qué cambió después:** un control solo se da por válido cuando se le ha visto bloquear. De ahí salieron los siete PR con fallos deliberados.

### Qué no delegaría a la IA sin supervisión

Contener un incidente en producción, aceptar un riesgo, autorizar una excepción y decidir qué se comunica a la SIC o a los titulares. Son decisiones con consecuencias legales y sobre personas, y alguien debe responder por ellas.

Tampoco le dejaría validar su propio trabajo. En este proyecto escribió controles que daban verde sin comprobar nada, y afirmó que un contenedor no corría como root cuando sí lo hacía. El texto era convincente; lo desmintió la evidencia.

Le delego borradores, pruebas, búsqueda de fallos y tareas repetitivas, con tres condiciones: permisos mínimos, evidencia ejecutable de cada afirmación y una persona que apruebe lo irreversible. La IA acelera el trabajo, pero no asume la responsabilidad.

## Desafíos y próximos pasos

### Desafíos

- **Dos requisitos incompatibles.** El pipeline exige cero fallos graves y el VAPT necesita código explotable. Se resolvió con dos aplicaciones y un control que falla si se dejan de detectar los fallos del laboratorio.
- **Controles en verde que no comprobaban nada.** Pasó con la política propia de Checkov, el playbook y Gitleaks. Ahora se prueban con casos que deben fallar.
- **Lo que solo aparece en AWS.** La primera conexión con identidad IAM superaba el plazo de 5 segundos, y ECR halló dos vulnerabilidades CRITICAL que Trivy clasificaba como MEDIUM. Ambas cosas están corregidas.
- **El enunciado y las fuentes no coinciden.** La IP del atacante figura en AS60729, no en AS213151. Los 45,7 GB leídos y los 49 GB enviados parecen el mismo volumen en distinta unidad. Las [contradicciones](ir/iocs.md#contradicciones-y-vacíos-detectados) quedaron documentadas sin forzarlas.

### Límites conocidos

- **Break-glass** no tiene prueba de principio a fin, porque faltan dos personas distintas de quien lo solicita.
- **GuardDuty, Security Hub, Access Analyzer, SCP, CloudFront con su WAF y la multirregión** solo están validados en el plan: la cuenta de AWS utilizada no admite esa configuración.
- **Entrega de Flow Logs al bucket inmutable:** no se comprobó en el despliegue real.
- **VirusTotal, AbuseIPDB y la API de Shodan** no se consultaron: requieren claves. La IP se enriqueció con RIPEstat, Onionoo, OTX, la lista de salidas de Tor y Shodan InternetDB.
- **Imagen de contenedor:** un HIGH sin corrección publicada se informa y no bloquea. Es una [desviación declarada](security/README.md#equivalencia-de-severidades).
- **Archivos del propio pipeline:** un PR que cambie `.github/` puede alterar sus controles. Lo cubre la revisión de un dueño del código, que hoy no es independiente.

### Próximos pasos

1. Incorporar a una segunda persona para las revisiones y a una tercera para probar break-glass, que exige dos aprobadores además del solicitante.
2. Ejecutar las reglas Sigma en un SIEM y asignar una guardia para las alertas.
3. Imponer MFA y pasar los usuarios humanos a IAM Identity Center.
4. Activar GuardDuty, Security Hub y las SCP en una organización real, y medir el puntaje.
5. Añadir DNS Firewall y firma de imágenes.
6. Automatizar el despliegue con OIDC, sin claves permanentes de AWS.

## Licencia

[LICENSE](LICENSE)
