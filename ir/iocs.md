# Indicadores de compromiso y contexto

Fecha de consulta de fuentes: 2026-12-27 (UTC). Respuestas crudas en `evidence/enrichment/`. Solo hubo consulta pasiva: nadie se conectó a la IP ni descargó la imagen.

Marca de cada dato:

- **H**: hecho de la línea de tiempo.
- **C**: cálculo directo sobre hechos.
- **F**: dato de una fuente externa consultada.
- **I**: inferencia.
- **S**: supuesto por confirmar.

## Indicadores externos

| Tipo | Valor | Marca | Origen | Uso |
|---|---|---|---|---|
| IP | `185.220.101.22` | H | GuardDuty T+00:00, Flow Logs T+01:10 | Threat Intel Set, NACL, búsqueda histórica |
| ASN atribuido a la IP | AS213151 | H (así figura en el enunciado) | GuardDuty T+00:00 | Solo contexto: las fuentes lo contradicen, ver [contradicciones](#contradicciones-y-vacíos-detectados) |
| Red de anonimización | Tor | H, confirmado por F | GuardDuty T+00:00, Onionoo | Alertar de toda sesión de consola desde una salida Tor |
| Flujo de red | `10.0.2.45:39201 → 185.220.101.22:443`, 38 min, ~49 GB salientes | H | Flow Logs T+01:10 | Localizar el registro exacto y su interfaz en Flow Logs |
| Puerto de origen | `39201` | H | Flow Logs T+01:10 | Identificar esa conexión y el proceso que la abrió. Es un puerto efímero (I): no sirve para bloquear ni para detectar otras |
| Puerto de destino | `443` | H | Flow Logs T+01:10 | Buscar otros flujos hacia la IP. Que sea TLS es I |
| Imagen Docker | `docker.io/attacker/exfil:latest` | H | CloudTrail T+01:40 | Búsqueda en ECS y registros. Bloquear registros externos; bloquear solo este nombre es trivial de evadir |
| Dominio DNS | No figura en la línea de tiempo | Dato ausente | GuardDuty T+01:50 | Extraerlo del hallazgo (playbook 4.5) |

## Secuencia de acciones de API

Cada llamada puede ser legítima por separado. El indicador es la **secuencia** en menos de dos horas. La línea de tiempo no dice qué identidad ejecutó cada una: buscarlo en `userIdentity`.

| Tiempo | Acción | Detalle | Marca | Detección |
|---|---|---|---|---|
| T+00:15 | `iam:CreateLoginProfile` | Sobre `svc-monitoring` | H | Alarma de cambios IAM |
| T+00:22 | `iam:AttachUserPolicy` | `AdministratorAccess` sobre `svc-monitoring` | H | Reglas Sigma 1 y 1b, según la hora; alarma de cambios IAM |
| T+00:35 | `s3:GetObject` × 387 | `fleetpay-prod-drivers`, 8 min, 45.7 GB | H | Regla Sigma 4; alarma de lectura masiva |
| T+00:58 | `kms:Decrypt` × 12 | CMK `prod-data-key` | H | Sin regla: el volumen es bajo y normal. Revisar `encryptionContext` |
| T+01:40 | `ecs:RegisterTaskDefinition` | Imagen `docker.io/attacker/exfil:latest`, en producción | H | Alarma de definiciones de tarea |
| T+01:45 | `cloudtrail:DeleteTrail` | Bloqueada por SCP | H | Regla Sigma 2; alarma de cambios en el trail |

Las alarmas son las del módulo `logging` de Terraform.

## Hallazgos de GuardDuty

| Tiempo | Tipo | Marca | Recurso |
|---|---|---|---|
| T+00:00 | `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` | H | Usuario IAM sin identificar |
| T+01:50 | `Trojan:EC2/DNSDataExfiltration` | H | `i-0abc1234def56789` |

## Activos e identidades afectados

No son indicadores para bloquear, sino alcance por contener.

| Activo | Papel | Marca |
|---|---|---|
| Usuario IAM **sin identificar** | Entró en T+00:00. Prioridad de investigación | H; que no sea `svc-monitoring` es I, confianza alta |
| `svc-monitoring` | Usuario de servicio que recibió consola y `AdministratorAccess` | H; que se usara como puerta trasera es I |
| `10.0.2.45` | Origen del tráfico saliente. No consta que sea `i-0abc1234def56789` | H |
| `i-0abc1234def56789` | Instancia con exfiltración por DNS | H |
| `fleetpay-prod-drivers` | Bucket leído de forma masiva | H |
| `prod-data-key` | CMK usada para descifrar | H |

## Patrones de comportamiento

| Patrón | Cálculo (C) | Lectura |
|---|---|---|
| Escalada | T+00:00 → T+00:22 | 22 minutos hasta que `svc-monitoring` fue administrador (C) |
| Lectura S3 | 387 objetos / 8 min | 48 por minuto; unos 242 en 5 min, 2,4 veces el umbral de la regla 4 (C) |
| Tasa de descarga | 45.7 GB / 480 s | 95 MB/s (762 Mbit/s), unos 118 MB por objeto (C). Coherente con una descarga automatizada desde dentro de AWS (I) |
| Tasa de salida | 49 GB / 2.280 s | 21 MB/s (172 Mbit/s) sostenidos en una sola conexión (C) |
| Preparación | T+00:43 → T+01:10 | 27 minutos entre el fin de la lectura y el inicio de la salida (C). Que se usaran para preparar los datos es I |
| Horario | Solo hay tiempos relativos | No se puede afirmar si fue fuera de horario; hace falta la hora absoluta |

## Contradicciones y vacíos detectados

1. **ASN.** El enunciado atribuye la IP a AS213151 (H). RIPEstat y Onionoo la sitúan en **AS60729**; AS213151 figura a nombre de otro titular, Christian Elsen; OTX muestra un tercero, AS208294 (F). El prefijo pudo cambiar de operador (S), así que **no se bloquea por ASN** y se registra la discrepancia.
2. **Un volumen, no dos.** 45.7 **GiB** son 49.07 **GB** (C): la lectura de S3 y la salida a Internet encajan como los mismos datos medidos en distinta unidad (I, confianza media). No se suman. Lo confirmaría comparar `bytesTransferredOut` de CloudTrail con los bytes de los Flow Logs, y el origen de las llamadas S3.
3. **La imagen maliciosa no explica esa salida.** Se registró a T+01:40, media hora después de iniciarse (H). Es persistencia o un segundo canal (I).
4. **La transferencia terminó antes del aviso.** 38 minutos desde T+01:10 llevan a T+01:48 (C). A T+02:00 los datos ya habían salido.
5. **387 lecturas y 12 descifrados** (H). Compatible con S3 Bucket Keys, que reduce llamadas a KMS, o con descifrar otra cosa (S). Lo aclara `encryptionContext`.
6. **`ConsoleLoginSuccess.B` no significa «acceso desde Tor».** Indica inicios de sesión correctos del **mismo usuario IAM** desde varias ubicaciones a la vez (F). Sugiere que el usuario legítimo también estaba activo (I). Su severidad por defecto es **Medium** (F): una alarma solo para HIGH no habría avisado.
7. **45.7 GB antes del incidente.** El contexto habla de ese volumen junto a una alerta de hace 48 h (H). No se descarta una fuga previa (S): la búsqueda empieza 48 h antes de T0 como mínimo, con `HUNT_START` en el playbook.
8. **El nombre `fleetpay`** sugiere datos de pago (S). Verificar el contenido real antes de comunicar.

## Enriquecimiento de 185.220.101.22

Todos los valores son F, con su fuente en la tercera columna.

| Atributo | Valor | Fuente |
|---|---|---|
| Geolocalización | Alemania; Brandenburg an der Havel (precisión de ciudad poco fiable) | RIPEstat (GeoLite) |
| ASN | AS60729, Stiftung Erneuerbare Freiheit; prefijo 185.220.101.0/24 | RIPEstat, Onionoo |
| Salida Tor | Sí, activa el día de la consulta. Relays `artikel10ber85` a `88`, vistos desde 2024-01-01 | Onionoo, lista oficial de salidas |
| Nombre DNS | `berlin01.tor-exit.artikel10.org` | Shodan InternetDB |
| Puertos | 80, 443, 9001, 9002; sin vulnerabilidades listadas | Shodan InternetDB |
| OTX | Presente en 50 pulsos (el máximo que devuelve esa consulta), sobre todo de redes de anonimización y honeypots | AlienVault OTX |
| MISP | No consultado: FleetSec no tiene instancia. OTX cubre el requisito «MISP u OTX» | |
| VirusTotal | **Pendiente de clave** | `enrich.py` con `VT_API_KEY` |
| AbuseIPDB | **Pendiente de clave** | `enrich.py` con `ABUSEIPDB_API_KEY` |
| Shodan (API completa) | **Pendiente de clave** | `enrich.py` con `SHODAN_API_KEY` |

La única otra dirección, `10.0.2.45`, es privada (RFC 1918): no tiene geolocalización, ASN ni reputación pública. El script se niega a enviarla a terceros.

**Valor para atribución: bajo.** Una salida Tor es compartida; identifica el anonimizador, no al atacante. Bloquear la IP es contención táctica: el atacante cambia de nodo. Sirve más detectar **cualquier** salida Tor con sesión de consola.

## Repetir el enriquecimiento

```bash
python3 ir/scripts/enrich.py          # usa el Threat Intel Set
```

Las claves se leen del entorno. Una fuente sin clave queda como «pendiente de clave», nunca con un valor supuesto.
