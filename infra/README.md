# Hardening de AWS con Terraform

Módulo `modules/security-baseline` y un entorno de demostración, `envs/demo`, que se planifica **sin cuenta AWS**.

| Comprobación | Resultado | Evidencia |
|---|---|---|
| `terraform validate` | Válido | [validate.txt](evidence/validate.txt) |
| `terraform plan` | 457 recursos por crear, 0 errores | [plan.txt](evidence/plan.txt) · [resumen](evidence/plan-resumen.json) |
| `terraform test` | 15 pruebas aprobadas | [test.txt](evidence/test.txt) |
| Pruebas de mutación | 8 violaciones introducidas, 8 detectadas | [test-mutations.txt](evidence/test-mutations.txt) |
| Checkov 3.4.18 | 0 fallos. Las omisiones llevan motivo en línea | [checkov.txt](evidence/checkov.txt) · [omisiones](evidence/checkov-resumen.json) |
| Política propia (22/3389) | 4 variantes inseguras bloqueadas | [test-policy.txt](evidence/test-policy.txt) |

Mapeo a CIS, ISO 27001 y Ley 1581: [compliance.md](compliance.md).

## Uso

Requisitos: Terraform 1.17, Docker, `jq` y Python 3. No hacen falta credenciales AWS: los scripts las desactivan.

```bash
infra/scripts/init.sh               # una vez: descarga providers e imagen de Checkov
infra/scripts/collect-evidence.sh   # ejecuta todo en paralelo y regenera infra/evidence
```

`init.sh` es el único paso que usa la red. Guarda los providers en `~/.cache/fleetsec/terraform-plugins`, o en `TF_PLUGIN_CACHE_DIR` si está definida, que es la carpeta que debe cachear el CI.

Cada pieza por separado:

```bash
cd infra/envs/demo
terraform validate
terraform plan
terraform test
cd ../../..
infra/scripts/test-mutations.sh     # demuestra que las pruebas detectan violaciones
infra/scripts/test-policy.sh        # demuestra que la política propia bloquea
```

## Arquitectura

```mermaid
flowchart LR
  U[Usuario] --> CF[CloudFront]
  W1[WAF CLOUDFRONT<br/>geo, rate limit, reglas AWS] -.-> CF
  CF -->|HTTPS + cabecera secreta| ALB
  W2[WAF REGIONAL] -.-> ALB
  subgraph VPC["VPC, 2 zonas de disponibilidad"]
    subgraph P[Capa public]
      ALB[ALB]
    end
    subgraph A["Capa app, sin ruta a Internet"]
      ECS[ECS Fargate]
      EP[Endpoints privados]
    end
    subgraph D["Capa data, NACL solo 5432 y 6379 desde app"]
      RDS[(RDS Multi-AZ)]
      VK[(Valkey Multi-AZ)]
    end
  end
  ALB --> ECS
  ECS -->|TLS, token IAM| RDS
  ECS -->|TLS, token| VK
  ECS --> EP
  EP --> S3[S3, KMS, Secrets Manager, ECR]
```

```mermaid
flowchart LR
  CT[CloudTrail multirregión] --> EV[(S3 evidencias<br/>Object Lock COMPLIANCE)]
  FL[VPC Flow Logs] --> EV
  FL --> CW[CloudWatch Logs]
  CT --> CW
  CW --> AL[17 alarmas] --> SNS[SNS cifrado]
  GD[GuardDuty<br/>17 regiones] -->|HIGH+ e identidad MEDIUM| EB[EventBridge] --> SNS
  CFG[AWS Config<br/>17 regiones] --> CB[(S3 config<br/>sin retención por defecto)]
  GD --> SH[Security Hub]
  CFG --> SH
```

| Submódulo | Contenido |
|---|---|
| `kms` | Siete CMK (rds, s3, ecs, secrets, cache, logs, events) con rotación anual |
| `iam` | Política de contraseñas, Access Analyzer, IMDSv2 y cifrado EBS por defecto, SCP |
| `storage` | Cuatro buckets y Block Public Access de cuenta |
| `network` | VPC de tres capas, SG, NACL, endpoints privados, Flow Logs |
| `database` | RDS PostgreSQL 17 y rotación de su credencial |
| `cache` | ElastiCache Valkey para el rate limiting y el secreto `REDIS_URL` |
| `compute` | ECR, ECS Fargate y roles por servicio |
| `edge` | ALB y CloudFront |
| `waf` | Web ACL, instanciada para CloudFront y para el ALB |
| `logging` | CloudTrail, metric filters, alarmas y SNS |
| `config` | Recorder en todas las regiones y 13 reglas gestionadas |
| `detection` | GuardDuty, Threat Intel Set, EventBridge y Security Hub |

## Decisiones que no son evidentes

**Cuatro buckets y no uno.** AWS Config [no entrega](https://docs.aws.amazon.com/config/latest/developerguide/manage-delivery-channel) a un bucket con retención por defecto de Object Lock, y los access logs de S3 [tampoco](https://docs.aws.amazon.com/AmazonS3/latest/userguide/enable-server-access-logging.html). Un único bucket inmutable validaría en Terraform y fallaría al operar. CloudTrail y Flow Logs van al inmutable. Los access logs usan SSE-S3 porque los del ALB [no admiten otra opción](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/enable-access-logging.html).

**La capa app no tiene salida a Internet.** No hay NAT ni ruta por defecto, y el endpoint de S3 solo alcanza buckets de la propia cuenta. En el incidente, 10.0.2.45 envió unos 49 GB a un nodo Tor por el puerto 443: aquí no existiría ese camino, ni se podría descargar `docker.io/attacker/exfil`. Coste asumido: los webhooks hacia terceros necesitan un proxy de salida con lista de destinos, que este módulo no incluye.

**La API no conoce la contraseña de la base de datos.** Se conecta con un token IAM temporal como `fleetsec_app`. El permiso `rds-db:connect` nombra a ese usuario y a ningún otro. Solo la tarea `migrator` recibe la credencial maestra, que RDS genera en Secrets Manager y rota cada 30 días sin Lambda. Los secretos los inyecta el *execution role* al arrancar; el código del contenedor solo dispone del *task role*, que en `migrator` no tiene ningún permiso.

**La clave JWT y el token de Valkey no quedan en el estado de Terraform.** Son valores efímeros que se escriben con argumentos *write-only*, así que tampoco aparecen en el plan. El token se entrega en el mismo `apply` a ElastiCache y a `REDIS_URL` en Secrets Manager. Límite real: si ese `apply` falla entre los dos, quedan desincronizados y hay que subir `cache_token_version`. La cabecera `X-Origin-Verify` sí queda en el estado, porque CloudFront no ofrece un argumento equivalente: el estado debe cifrarse y restringirse.

**Rotar el token de Valkey.** Subir `cache_token_version`, aplicar y redesplegar `api`. La estrategia `ROTATE` mantiene válido el token anterior mientras se sustituyen las tareas.

**Replicación de Valkey en la NACL.** AWS no documenta si el tráfico entre nodos atraviesa las NACL del cliente. Se admiten puertos altos solo entre subredes de datos. Si los Flow Logs muestran que no se usan, se pueden retirar.

**Avisos de GuardDuty: HIGH+ no basta.** El primer evento del incidente, `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B`, tiene [severidad Medium por defecto](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html). Con solo la regla HIGH+ que pide el escenario, nadie habría recibido ese aviso. Una segunda regla cubre los hallazgos Medium (4 a 6.9) sobre identidades IAM:

| Prefijo | Por qué se incluye |
|---|---|
| `UnauthorizedAccess:IAMUser/` | Consola desde ubicaciones simultáneas, Tor e IP maliciosas |
| `InitialAccess:IAMUser/` | Primer uso anómalo de una credencial |
| `CredentialAccess:IAMUser/` | Credenciales comprometidas |
| `PrivilegeEscalation:IAMUser/` | El patrón de `AttachUserPolicy` |
| `Persistence:IAMUser/` | El patrón de `CreateLoginProfile` |
| `DefenseEvasion:IAMUser/` | Acciones antiforenses |
| `Recon:IAMUser/` | Enumeración desde Tor o IP maliciosas |

Las dos reglas no se solapan, así que cada hallazgo avisa una vez. Se limita a identidades para no convertir todo Medium en ruido. `Stealth:IAMUser/CloudTrailLoggingDisabled` y `Policy:IAMUser/RootCredentialUsage` son Low: los cubren las alarmas `trail-tampering` y `root-usage`.

**`ssl=1` y `rds.force_ssl=1`.** El segundo es el que rechaza conexiones sin TLS. La documentación de RDS advierte que algunos parámetros listados no son modificables y no aclara el caso de `ssl`. Si la API lo rechaza al aplicar, `db_manage_ssl_parameter = false` lo retira sin perder la garantía.

**Root sin claves es un control detectivo.** Terraform no puede borrar ni impedir claves de root. Lo vigilan `iam-root-access-key-check`, `root-account-mfa-enabled` y una alarma. La SCP deniega además toda acción de root en las cuentas miembro.

**La SCP cubre la familia antiforense completa.** En el incidente se bloqueó `DeleteTrail`, pero `StopLogging`, `UpdateTrail` o `PutEventSelectors` consiguen lo mismo. También impide adjuntar `AdministratorAccess`. Las SCP no afectan a la cuenta de administración de la organización.

**Rotación de contraseñas a 90 días.** Se cumple porque la pide el escenario. CIS ya no lo incluye en v1.4.

**Object Lock COMPLIANCE es irreversible.** Durante `object_lock_days` nadie puede borrar esos objetos, tampoco root. La variable solo acepta entre 90 y 3650 días. Para probar en una cuenta real, usar una desechable.

## WAF

La misma web ACL se crea dos veces. **La de CloudFront es la autoritativa.** En el ALB la conexión llega desde CloudFront, así que hay que leer `X-Forwarded-For`, y AWS WAF usa [la primera dirección de la cabecera](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-forwarded-ip-address.html) para geo y rate limit. Esa posición la controla el cliente, que puede falsificarla. El ALB queda como segunda barrera y solo acepta tráfico de nuestra distribución: prefix list de CloudFront en el SG y cabecera secreta en el listener.

| Regla | Acción | Alcance |
|---|---|---|
| Geo-restricción CO, PE, US | BLOCK | Ambas |
| 1000 peticiones por IP en 5 min sobre `/auth/` | BLOCK, 429 | Ambas |
| `AWSManagedRulesSQLiRuleSet` | BLOCK | Ambas |
| `AWSManagedRulesKnownBadInputsRuleSet` | BLOCK | Ambas |
| `AWSManagedRulesCommonRuleSet` | Mixta, ver abajo | Ambas |
| `AWSManagedRulesAnonymousIpList` | COUNT | CloudFront |

**Capacidad en CloudFront:** 700 (Common) + 200 (SQLi) + 200 (KnownBadInputs) + 50 (Anonymous) + 24 (rate limit) + 2 (geo) = **1176 WCU**. El máximo por web ACL es 5000 y el precio base cubre 1500. Cálculo propio a partir de la documentación. AWS devuelve la cifra exacta al crear la ACL.

El rate limit del WAF frena volumen. El *credential stuffing* lento lo frena el límite por cuenta de la aplicación (V-07). Los operadores móviles comparten IP entre muchos usuarios (CGNAT): vigilar los 429 legítimos.

### CommonRuleSet: COUNT o BLOCK por regla

| Regla | Acción | Motivo |
|---|---|---|
| `NoUserAgent_HEADER` | COUNT | Los dispositivos de telemetría pueden no enviar User-Agent |
| `SizeRestrictions_BODY` | COUNT | La importación de viajes en XML puede superar 8 KB. El tamaño lo limita la aplicación |
| `CrossSiteScripting_BODY` | COUNT | El XML legítimo puede parecer marcado HTML. La API no devuelve HTML |
| `UserAgent_BadBots_HEADER` | BLOCK | Ningún cliente legítimo se identifica como escáner |
| `SizeRestrictions_QUERYSTRING` | BLOCK | Las consultas de la API son cortas |
| `SizeRestrictions_Cookie_HEADER` | BLOCK | La API no usa cookies |
| `SizeRestrictions_URIPATH` | BLOCK | Las rutas son cortas y conocidas |
| `EC2MetaDataSSRF_BODY` | BLOCK | Cubre `/webhooks/test`: es justo el ataque V-03 |
| `EC2MetaDataSSRF_COOKIE` | BLOCK | Sin uso legítimo |
| `EC2MetaDataSSRF_URIPATH` | BLOCK | Sin uso legítimo |
| `EC2MetaDataSSRF_QUERYARGUMENTS` | BLOCK | Sin uso legítimo |
| `GenericLFI_QUERYARGUMENTS` | BLOCK | Cubre `/documents?file=` (V-06) |
| `GenericLFI_URIPATH` | BLOCK | Sin uso legítimo |
| `GenericLFI_BODY` | BLOCK | Ningún cuerpo lleva rutas de archivo |
| `RestrictedExtensions_URIPATH` | BLOCK | La API no sirve archivos por ruta |
| `RestrictedExtensions_QUERYARGUMENTS` | BLOCK | Los documentos no usan extensiones de sistema |
| `GenericRFI_QUERYARGUMENTS` | BLOCK | Ningún parámetro GET recibe URL |
| `GenericRFI_BODY` | BLOCK | Detecta URL con IP literal. Los webhooks válidos usan nombres de host |
| `GenericRFI_URIPATH` | BLOCK | Sin uso legítimo |
| `CrossSiteScripting_COOKIE` | BLOCK | La API no usa cookies |
| `CrossSiteScripting_QUERYARGUMENTS` | BLOCK | Los nombres de conductores no contienen marcado |
| `CrossSiteScripting_URIPATH` | BLOCK | Sin uso legítimo |

Criterio para pasar de COUNT a BLOCK: revisar en los registros las coincidencias de la regla y confirmar que ninguna corresponde a tráfico legítimo.

Los registros del WAF omiten `Authorization`, `Cookie`, la cabecera secreta y la *query string*, que en `/drivers/search` lleva nombres de personas.

### Geo-restricción y usuarios con VPN

- **Usuario legítimo con VPN en otro país:** queda bloqueado, aunque esté en Colombia. Es el impacto más frecuente.
- **Empleado o cliente de viaje:** también queda bloqueado.
- **Atacante con VPN o servidor en un país permitido:** pasa. Estados Unidos concentra mucha oferta de hosting, así que la geo-restricción reduce ruido y no autentica a nadie.

**Excepciones:**

1. La solicitud entra como ticket con responsable, motivo, CIDR y fecha de vencimiento.
2. Solo se admiten IP de salida fijas, como la VPN corporativa de un cliente. Nunca rangos de VPN comerciales.
3. Se añade a `geo_exception_cidrs` mediante PR, que deja la auditoría en Git.
4. Al vencer, otro PR la retira.
5. La excepción solo exime de la regla geográfica: rate limit y reglas gestionadas siguen activos.

Para personal que viaja, la vía es la VPN corporativa con salida en un país permitido. `AnonymousIpList` en COUNT mide cuánto tráfico llega por Tor o VPN antes de decidir si se bloquea.

## Límites

Un plan sin cuenta demuestra que la configuración es coherente, no que AWS la acepte. Quedan por comprobar al aplicar:

- Cuotas, nombres de bucket ya ocupados y permisos de quien aplica.
- Si RDS admite `ssl` en el parameter group.
- La entrega de Flow Logs al bucket con retención por defecto: no encontré documentación que la confirme ni la niegue.
- El puntaje de Security Hub. El objetivo de 80 % **no es verificable sin cuenta**.
- La SCP, que solo se crea desde la cuenta de administración. En otra cuenta, usar `create_scp = false`.
- `aws_iam_service_linked_role` de Config: si ya existe en la cuenta, hay que importarlo.
- `cloudfront_prefix_list_id`, dominio, certificado y digest de imagen son valores de ejemplo.

Fuera del módulo queda el proxy de salida para webhooks: por eso `WEBHOOK_ALLOWED_HOSTS` va vacío en ECS.

La conexión que ve la aplicación en ECS viene del ALB, no del cliente. Con `TRUSTED_PROXY_HOPS=2` lee `X-Forwarded-For` contando desde el final: el último valor es CloudFront visto por el ALB y el penúltimo, el cliente visto por CloudFront. El primero lo puede falsificar el cliente y no se usa.

El Threat Intel Set se carga solo en la región principal. Security Hub y las reglas de AWS Config también: en las demás regiones, Config graba y GuardDuty detecta y reenvía.
