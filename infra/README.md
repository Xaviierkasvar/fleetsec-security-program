# Hardening de AWS con Terraform

Módulo `modules/security-baseline` y dos entornos: `envs/demo`, completo, que se planifica **sin cuenta AWS**, y `envs/aws-demo`, reducido, que se despliega en una cuenta real y se destruye. Las cifras de esta tabla son de `envs/demo` salvo que se indique.

| Comprobación | Resultado | Evidencia |
|---|---|---|
| `terraform validate` | Válido | [validate.txt](evidence/validate.txt) |
| `terraform plan` | 458 recursos por crear, 0 errores | [plan.txt](evidence/plan.txt) · [resumen](evidence/plan-resumen.json) |
| `terraform test` | 16 pruebas aprobadas | [test.txt](evidence/test.txt) |
| Pruebas de mutación | 11 violaciones introducidas, 11 detectadas | [test-mutations.txt](evidence/test-mutations.txt) |
| Checkov 3.4.18 | 0 fallos. Las omisiones llevan motivo en línea | [checkov.txt](evidence/checkov.txt) · [omisiones](evidence/checkov-resumen.json) |
| Política propia (22/3389) | 4 variantes inseguras bloqueadas | [test-policy.txt](evidence/test-policy.txt) |
| Perfil `aws-demo`, `terraform test` | 9 pruebas aprobadas | [test-aws-demo.txt](evidence/test-aws-demo.txt) |
| Perfil `aws-demo`, plan, guarda y script | Sin fallos, con AWS simulado | [test-aws-demo-script.txt](evidence/test-aws-demo-script.txt) |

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
  FL --> CF[CloudWatch Logs<br/>consulta]
  CT --> CW[CloudWatch Logs]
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

**La capa app no tiene salida a Internet.** No hay NAT ni ruta por defecto, y el endpoint de S3 solo alcanza dos destinos: los buckets de la propia cuenta y, únicamente para leer, el bucket de AWS con las capas de ECR. En el incidente, 10.0.2.45 envió unos 49 GB a un nodo Tor por el puerto 443: aquí no existiría ese camino, ni se podría descargar `docker.io/attacker/exfil`. Coste asumido: los webhooks hacia terceros necesitan un proxy de salida con lista de destinos, que este módulo no incluye. Límite: la exfiltración por DNS a través del resolver de la VPC sigue siendo posible. El módulo no incluye Route 53 Resolver DNS Firewall.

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

Las dos reglas no se solapan, así que cada evento genera un solo aviso. Si un hallazgo se repite, GuardDuty envía [eventos posteriores](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html), agrupados aquí cada 15 minutos, y cada uno avisa de nuevo. Se limita a identidades para no convertir todo Medium en ruido. `Stealth:IAMUser/CloudTrailLoggingDisabled` y `Policy:IAMUser/RootCredentialUsage` son Low: los cubren las alarmas `trail-tampering` y `root-usage`.

**`ssl=1` y `rds.force_ssl=1`.** El segundo es el que rechaza conexiones sin TLS. La documentación de RDS advierte que algunos parámetros listados no son modificables y no aclara el caso de `ssl`. Si la API lo rechaza al aplicar, `db_manage_ssl_parameter = false` lo retira sin perder la garantía.

**Root sin claves es un control detectivo.** Terraform no puede borrar ni impedir claves de root. Lo vigilan `iam-root-access-key-check`, `root-account-mfa-enabled` y una alarma. La SCP deniega además toda acción de root en las cuentas miembro a las que se adjunta. Una tarea que exija root, como cambiar su contraseña, requiere separarla antes.

**La SCP cubre 30 acciones antiforenses, no solo `DeleteTrail`.** En el incidente se bloqueó esa, pero `StopLogging`, `UpdateTrail` o `PutEventSelectors` consiguen lo mismo. `terraform test` exige esta lista exacta:

| Servicio | Acciones denegadas | Alcance |
|---|---|---|
| CloudTrail | `DeleteTrail`, `StopLogging`, `UpdateTrail`, `PutEventSelectors` | Todo |
| AWS Config | `DeleteConfigurationRecorder`, `StopConfigurationRecorder`, `PutConfigurationRecorder`, `DeleteDeliveryChannel`, `PutDeliveryChannel` | Todo |
| GuardDuty | `DeleteDetector`, `UpdateDetector`, `DisassociateFromAdministratorAccount`, `DisassociateFromMasterAccount` | Todo |
| Security Hub | `DisableSecurityHub` | Todo |
| EC2 | `DeleteFlowLogs` | Todo |
| KMS | `DisableKey`, `DisableKeyRotation`, `ScheduleKeyDeletion` | Todo |
| Organizations | `LeaveOrganization` | Todo |
| CloudWatch Logs | `DeleteLogGroup`, `DeleteLogStream`, `DeleteMetricFilter`, `PutRetentionPolicy` | Grupos del módulo |
| EventBridge | `DeleteRule`, `DisableRule`, `RemoveTargets` | Reglas de GuardDuty del módulo |
| CloudWatch | `DeleteAlarms`, `DisableAlarmActions` | Alarmas del módulo |
| SNS | `DeleteTopic`, `Unsubscribe` | Tema de alertas |

- **Por qué KMS y Organizations.** Object Lock impide borrar las evidencias, pero sin su CMK serían ilegibles. Salir de la organización retira la SCP.
- **Por qué cuatro servicios van acotados.** Otras aplicaciones y el autoescalado borran sus propios grupos, reglas y alarmas. Los grupos `/aws/...` que crean RDS y ECS por su cuenta quedan fuera. El alcance sale del prefijo `fleetsec-<entorno>`: una cuenta con otro prefijo solo recibe las filas «Todo».
- **Quién queda exento.** Solo los roles de `security_admin_role_arns`. Uno de ellos debe aplicar este módulo, porque crear el trail y el grabador usa acciones denegadas. El rol de respuesta no lo está ni lo necesita: el playbook no usa ninguna de estas 30 acciones.
- **Qué no cubre.** `kms:PutKeyPolicy`, porque la contención la necesita. Tampoco reescribir una regla, alarma o filtro con `PutRule`, `PutMetricAlarm` o `PutMetricFilter`, silenciar hallazgos con `guardduty:CreateFilter` ni borrar objetos de los buckets `config` y `access-logs`, que no tienen Object Lock.

La SCP también impide adjuntar `AdministratorAccess`, salvo a los roles exentos, y lanzar instancias sin IMDSv2. No impide una política propia con los mismos permisos ni `CreateLoginProfile`: eso se detecta con la alarma `iam-changes`, no se bloquea. Ocupa menos de los [10.240 caracteres](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html) que admite AWS, y una prueba lo comprueba.

**Una SCP sin destino no protege nada.** `scp_target_ids` indica las OU o cuentas. `envs/demo` usa una OU ficticia, y una prueba falla si el plan no contiene el adjunto. Las SCP no afectan a la cuenta de administración de la organización.

**Rotación de contraseñas a 90 días.** Se cumple porque la pide el escenario. CIS ya no lo incluye en v1.4.

**Object Lock COMPLIANCE es irreversible.** Durante `object_lock_days` nadie puede borrar esos objetos, tampoco root. La variable acepta entre 90 y 3650 días. La única excepción es `allow_short_object_lock`, que admite desde 1 día y exige `ephemeral_environment`: la usa `envs/aws-demo`. Para probar en una cuenta real, usar una desechable.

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

Los registros del WAF omiten `Authorization`, `Cookie`, la cabecera secreta y la *query string*, que en `/drivers/search` lleva nombres de personas. Los access logs del ALB no permiten omitirla: [guardan la URL completa](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html), así que el bucket `access-logs` contiene datos personales.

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

## Despliegue de demostración

`envs/aws-demo` despliega el mismo módulo en una cuenta de plan gratuito, en `us-east-2`, para probarlo y destruirlo. Los interruptores del módulo conservan por defecto el comportamiento de `envs/demo`.

### Qué cambia respecto a `envs/demo`

| Control | En `aws-demo` | Motivo |
|---|---|---|
| CloudFront y su WAF | No. El ALB atiende solo a `allowed_client_cidrs` | La cuenta no admite WAF con CloudFront |
| GuardDuty, Security Hub, Access Analyzer, SCP | No | Bloqueados por las SCP que AWS aplica a la cuenta |
| CloudTrail | Solo `us-east-2` | El plan no admite funciones multirregión |
| IP del cliente | La de la conexión, en el WAF. `TRUSTED_PROXY_HOPS=1` en la API | Solo hay un proxy, el ALB |
| Certificado | Autofirmado e importado en ACM | No hay dominio propio |
| Object Lock COMPLIANCE | 1 día | Poder destruirlo. El módulo exige 90 salvo `allow_short_object_lock`, que solo admite un entorno desechable |
| Protección de borrado, snapshot final, ventanas de secretos | Desactivados. CMK con 7 días, el mínimo de AWS | Poder destruirlo |
| Copias de RDS | 1 día | Hay informes públicos, no documentación, de que el plan gratuito rechaza más. Se ajusta con `db_backup_retention_days` |
| Endpoints de interfaz | En una zona | Se cobran por zona |
| Config, IMDSv2 y cifrado EBS por defecto | Solo en `us-east-2`, en lugar de 17 regiones | El plan no admite otras regiones |
| Regla de Config sobre GuardDuty | Excluida: quedan 12 de 13 | Sin GuardDuty siempre fallaría |
| Parámetro `ssl` de RDS | No se declara, por si la API lo rechaza. `rds.force_ssl=1` sigue exigiendo TLS | Evitar un fallo a mitad del despliegue |
| Tamaños | Los mínimos, sin autoescalado del almacenamiento de RDS | Costo |

RDS y Valkey siguen siendo Multi-AZ, con cifrado y TLS obligatorio.

**Lo que esta demostración no prueba:** los servicios de las dos primeras filas ni la entrega de Flow Logs a S3, que no se comprobó. Además, IAM registra sus eventos en `us-east-1`, así que con el trail de una región las alarmas `iam-changes` y las de root en servicios globales no se disparan.

### Preparación

```bash
mkdir -p -m 700 ~/.local/state/fleetsec/aws-demo
cp infra/envs/aws-demo/config.example.json ~/.local/state/fleetsec/aws-demo/config.json
# Editar: account_id, tu IP pública como /32 y, si se quiere, alert_emails
export AWS_PROFILE=fleetsec
```

Requiere además AWS CLI v2, `openssl` y `curl`. El perfil debe tener `region = us-east-2`. En `config.json` cabe cualquier variable de `envs/aws-demo/variables.tf`, por ejemplo `"db_multi_az": false`.

### Orden de despliegue

ECS no puede arrancar sin imagen ni la API sin esquema: hay tres etapas, y `plan` deduce cuál toca.

| Paso | Orden | Resultado |
|---|---|---|
| 1 | `infra/scripts/aws-demo.sh cost` | Costo previsto. No usa la cuenta |
| 2 | `aws-demo.sh plan` y `aws-demo.sh up <huella>` | Infraestructura, con la API a cero tareas |
| 3 | `aws-demo.sh push-image` | Imagen en ECR, fijada por digest, y su análisis |
| 4 | `plan` y `up <huella>` | Tareas con la imagen real |
| 5 | `aws-demo.sh migrate` | Esquema y rol de aplicación |
| 6 | `plan` y `up <huella>` | API con dos tareas |
| 7 | `aws-demo.sh verify` | Login real, 403 de la API, ataque bloqueado por el WAF y estado de RDS, Valkey y CloudTrail |
| 8 | `aws-demo.sh down` | Destrucción y comprobación |

`aws-demo.sh status` muestra en cualquier momento la etapa y los recursos con costo.

Protecciones del script:

- Exige el perfil `fleetsec`, la cuenta de `config.json` y la región. Rechaza claves AWS sueltas en el entorno.
- `up` solo aplica el plan guardado cuya huella mostró `plan`, una vez, y pide escribir `aws-demo`. `down` también lo pide.
- [aws-demo-guard.jq](scripts/aws-demo-guard.jq) rechaza el plan si incluye un servicio bloqueado, un data source, otra región, una entrada abierta o algo que no se pueda destruir.

### Destrucción

`down` destruye, borra los grupos de registro que crean RDS y ECS por su cuenta y comprueba servicio por servicio y por etiquetas. Si una consulta falla, no da el resultado por limpio.

La primera vez termina con código 3: quedan las 7 CMK, que cuestan unos 0,23 USD al día en total, y el bucket de evidencias que depende de ellas, porque COMPLIANCE impide borrar cada objeto hasta un día después de escribirlo, también a root. El script indica desde cuándo **repetir `down`**, que lo elimina. Si después de esa hora el bucket sigue ahí, lo trata como un fallo y termina con código 1. El almacenamiento de esos registros cuesta además 0,023 USD por GB y mes.

El 2026-12-28 tardó 35 minutos. Terraform agotó 20 esperando la baja del servicio de ECS, que AWS ya daba por inactivo, y el script completó el borrado en el segundo intento.

El segundo `down` se ejecutó el 2026-12-29 a las 04:55 UTC, cinco minutos después de vencer la retención, y terminó con código 0. Eliminó el bucket, con sus 172 versiones de objetos, y programó el borrado de las 7 CMK para el 2027-01-05. [destroy.txt](evidence/aws-demo/destroy.txt) recoge el antes, la salida y una consulta posterior a AWS.

Tras el segundo `down` quedan, sin costo:

- Las 7 CMK en espera de borrado durante 7 días. AWS [no las cobra](https://aws.amazon.com/kms/pricing/) en ese estado.
- Los roles vinculados que AWS crea para RDS, ElastiCache, ECS y ELB, y las definiciones de tarea inactivas.

Se puede volver a desplegar sin esperar, también entre los dos `down`: los alias de KMS quedan libres y, si el bucket sigue retenido, el estado lo conserva.

Destruir también deja **sin configurar cuatro ajustes de la cuenta, aunque estuvieran activos antes**: política de contraseñas, bloqueo de acceso público de S3, cifrado EBS por defecto e IMDSv2 por defecto. Por eso conviene una cuenta sin otros usos. Además, `down` borra el grupo de registros `RDSOSMetrics` si no queda ninguna instancia RDS en la región, y el bucket de evidencias pasa su último día sin su política ni su bloqueo de acceso público, aunque sigue siendo privado.

### Costo

[costo.txt](evidence/aws-demo/costo.txt) se calcula con el plan y la [lista pública de precios](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/index.json) de `us-east-2`: **0,24 USD por hora, 5,86 por día** y unos **9,43 USD por una prueba de 4 h y una grabación de 4 h**, cada una con su despliegue.

| Mayor cargo por hora | USD/h | Cómo reducirlo |
|---|---|---|
| Endpoints de interfaz | 0,050 | Ya están en una zona. En dos costarían el doble |
| Fargate, 2 tareas | 0,049 | Una sola tarea lo reduce a la mitad, sin alta disponibilidad |
| ALB, con sus 2 IPv4 y 1 LCU | 0,041 | Necesario: exige dos zonas |

- Supuestos: cargos mensuales prorrateados por hora, sin nivel gratuito, impuestos ni créditos. Las métricas de Container Insights y el uso por sesión son estimaciones declaradas en `SUPUESTOS`, y se supone 1 LCU constante, en [aws-demo-cost.py](scripts/aws-demo-cost.py).
- En estas dos sesiones de 4 h, el uso supuesto cuesta casi cuatro veces más que las horas: AWS Config cobra por cada cambio y evaluación, así que **cada ciclo de creación y destrucción** suma unos 3 USD supuestos. Repetir despliegues cuesta más que alargar uno.
- No se pueden prever: tráfico del WAF, volumen de registros, peticiones a KMS y transferencia de salida.

### Resultado del despliegue del 2026-12-28 (UTC)

AWS aceptó los 206 recursos sin errores. [verify.txt](evidence/aws-demo/verify.txt) recoge las 16 comprobaciones finales, todas correctas: registro y login reales, 401 y 403 de la API, una inyección SQL bloqueada por el WAF, y el estado de RDS, Valkey y CloudTrail.

La primera ejecución dio cuatro fallos con una sola causa, corregida en la aplicación: la primera conexión con identidad IAM tardaba más que el plazo de 5 s. [ecr.md](evidence/aws-demo/ecr.md) muestra el análisis de la imagen antes y después de retirar Perl, donde ECR halló dos vulnerabilidades CRITICAL.

### Estado y secretos

El estado es local, en `~/.local/state/fleetsec/aws-demo`, con permisos 600. No contiene contraseñas: la clave JWT, el token de Valkey y la clave del certificado son argumentos write-only, y la credencial maestra la crea RDS. Sí contiene el ID de cuenta y la IP autorizada. La clave del certificado queda en esa carpeta hasta el `down` final.

**Si se pierde ese archivo, `down` no puede destruir nada** y hay que borrar a mano lo que liste `status`.

`verify` guarda su salida en `evidence/aws-demo/verify.txt` con cuenta, ARN, IP y nombre del ALB redactados.

## Límites

Un plan sin cuenta demuestra que la configuración es coherente, no que AWS la acepte. Quedan por comprobar al aplicar:

- Cuotas, nombres de bucket ya ocupados y permisos de quien aplica.
- Si RDS admite `ssl` en el parameter group.
- La entrega de Flow Logs al bucket con retención por defecto: no encontré documentación que la confirme ni la niegue. El despliegue del 2026-12-28 creó ese Flow Log, pero no se comprobó si llegaban objetos, y el bucket ya se eliminó. Sigue sin verificar.
- El puntaje de Security Hub. El objetivo de 80 % **no es verificable sin cuenta**.
- La SCP, que solo se crea desde la cuenta de administración. En otra cuenta, usar `create_scp = false`. `envs/demo` lo planifica todo en una sola cuenta de ejemplo. En una organización real, la SCP se aplica desde administración y el resto en una cuenta miembro de la OU: en la de administración, el trail quedaría sin esta protección.
- `aws_iam_service_linked_role` de Config: si ya existe en la cuenta, usar `create_config_service_linked_role = false`.
- `cloudfront_prefix_list_id`, dominio, certificado, digest de imagen, OU de la SCP y rol exento son valores de ejemplo.

Fuera del módulo queda el proxy de salida para webhooks: por eso `WEBHOOK_ALLOWED_HOSTS` va vacío en ECS.

La conexión que ve la aplicación en ECS viene del ALB, no del cliente. Con `TRUSTED_PROXY_HOPS=2` lee `X-Forwarded-For` contando desde el final: el último valor es CloudFront visto por el ALB y el penúltimo, el cliente visto por CloudFront. El primero lo puede falsificar el cliente y no se usa.

El Threat Intel Set se carga solo en la región principal. Security Hub y las reglas de AWS Config también: en las demás regiones, Config graba y GuardDuty detecta y reenvía.
