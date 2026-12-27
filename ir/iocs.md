# Indicadores de compromiso y contexto

Fecha de consulta de fuentes: 2026-12-27 (UTC). Respuestas crudas en `evidence/enrichment/`. Solo hubo consulta pasiva: nadie se conectó a la IP ni descargó la imagen.

**H** = hecho de la línea de tiempo · **I** = inferencia · **S** = supuesto por confirmar.

## Indicadores externos

| Tipo | Valor | Origen | Uso |
|---|---|---|---|
| IP | `185.220.101.22` | GuardDuty T+00:00, Flow Logs T+01:10 | Threat Intel Set, NACL, búsqueda histórica |
| Imagen Docker | `docker.io/attacker/exfil:latest` | CloudTrail T+01:40 | Búsqueda en ECS y registros. Bloquear registros externos; bloquear solo este nombre es trivial de evadir |
| Dominio DNS | No figura en la línea de tiempo | GuardDuty T+01:50 | Extraerlo del hallazgo (playbook 4.5) |

## Activos e identidades afectados

No son indicadores para bloquear, sino alcance por contener.

| Activo | Papel |
|---|---|
| Usuario IAM **sin identificar** | Entró en T+00:00. Prioridad de investigación |
| `svc-monitoring` | Usuario de servicio convertido en puerta trasera con consola y `AdministratorAccess` |
| `10.0.2.45` | Origen del tráfico saliente. No consta que sea `i-0abc1234def56789` |
| `i-0abc1234def56789` | Instancia con exfiltración por DNS |
| `fleetpay-prod-drivers` | Bucket leído de forma masiva |
| `prod-data-key` | CMK usada para descifrar |

## Patrones de comportamiento

| Patrón | Cálculo | Lectura |
|---|---|---|
| Escalada | T+00:00 → T+00:22 | 22 minutos hasta administrador |
| Lectura S3 | 387 objetos / 8 min | 48 por minuto; unos 242 en 5 min, 2,4 veces el umbral de la regla 4 |
| Tasa de descarga | 45.7 GB / 480 s | 95 MB/s (762 Mbit/s), unos 118 MB por objeto. Coherente con una descarga automatizada desde dentro de AWS **(I)** |
| Tasa de salida | 49 GB / 2.280 s | 21 MB/s (172 Mbit/s) sostenidos en una sola conexión |
| Preparación | T+00:43 → T+01:10 | 27 minutos entre el fin de la lectura y el inicio de la salida |
| Horario | Solo hay tiempos relativos | No se puede afirmar si fue fuera de horario; hace falta la hora absoluta |

## Contradicciones y vacíos detectados

1. **ASN.** El enunciado atribuye la IP a AS213151. RIPEstat y Onionoo la sitúan en **AS60729**; AS213151 figura a nombre de otro titular (Christian Elsen). OTX muestra un tercero, AS208294. El prefijo pudo cambiar de operador, así que **no se bloquea por ASN** y se registra la discrepancia.
2. **Un volumen, no dos.** 45.7 **GiB** son 49.07 **GB**: la lectura de S3 y la salida a Internet encajan como los mismos datos medidos en distinta unidad **(I, confianza media)**. No se suman. Lo confirmaría comparar `bytesTransferredOut` de CloudTrail con los bytes de los Flow Logs, y el origen de las llamadas S3.
3. **La imagen maliciosa no explica esa salida.** Se registró a T+01:40, media hora después de iniciarse. Es persistencia o un segundo canal.
4. **La transferencia terminó antes del aviso.** 38 minutos desde T+01:10 llevan a T+01:48. A T+02:00 los datos ya habían salido.
5. **387 lecturas y 12 descifrados.** Compatible con S3 Bucket Keys, que reduce llamadas a KMS, o con descifrar otra cosa. Lo aclara `encryptionContext`.
6. **`ConsoleLoginSuccess.B` no significa «acceso desde Tor».** Indica inicios de sesión correctos del **mismo usuario IAM** desde varias ubicaciones a la vez. Sugiere que el usuario legítimo también estaba activo. Su severidad por defecto es **Medium**: una alarma solo para HIGH no habría avisado.
7. **45.7 GB antes del incidente.** El contexto habla de ese volumen junto a una alerta de hace 48 h. No se descarta una fuga previa: la búsqueda empieza 48 h antes de T0 como mínimo.
8. **El nombre `fleetpay`** sugiere datos de pago **(S)**. Verificar el contenido real antes de comunicar.

## Enriquecimiento de 185.220.101.22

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
