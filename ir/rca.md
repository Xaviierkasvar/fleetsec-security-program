# Análisis de causa raíz

Basado solo en la línea de tiempo recibida. Las conclusiones cambian si la evidencia de la última sección las contradice.

## Causa raíz

**Hecho:** un usuario IAM entró por consola desde Tor en T+00:00 y, 22 minutos después, `svc-monitoring` tenía `AdministratorAccess`.

**Inferencia, confianza media-alta:** la causa raíz es que un usuario IAM podía entrar con contraseña desde cualquier lugar y tenía permisos para **modificar identidades**. La línea de tiempo no dice quién ejecutó `CreateLoginProfile` ni `AttachUserPolicy`. Se atribuyen a la sesión inicial por tres motivos:

- Ocurren 15 y 22 minutos después de ese acceso, sin otra entrada registrada.
- `svc-monitoring` no pudo ser quien entró en T+00:00: `CreateLoginProfile` falla si el usuario ya tiene contraseña, así que no la tenía hasta T+00:15.
- Ambas acciones exigen permisos IAM que una cuenta de monitorización no debería tener.

**Alternativa abierta:** que se usara además otra credencial, por ejemplo una clave de `svc-monitoring` con permisos IAM. Lo resuelve `userIdentity` en ambos eventos. La contención no espera a saberlo: trata como comprometidas la identidad inicial y `svc-monitoring`.

**Causa que agravó el impacto:** hubo señales a tiempo y no consta ninguna reacción antes de T+02:00. El primer hallazgo llegó 35 minutos antes de la lectura de datos y 70 antes de la salida. La alerta externa llegó 48 horas antes. FleetSec tenía detección, pero no una respuesta a tiempo.

## Vector inicial

| Hipótesis | A favor | En contra | Confianza |
|---|---|---|---|
| **H1. Contraseña de un usuario IAM robada (phishing, infostealer o reutilización), sin MFA efectivo** | Aviso externo de credenciales; entrada directa por consola; el hallazgo es de un usuario IAM con sesiones en varias ubicaciones | El aviso no dice qué tipo de credencial | **Media-alta** |
| H2. Clave de acceso filtrada en código o CI | Encaja con «credenciales AWS» del aviso | Una clave no abre consola por sí sola; haría falta un paso previo no registrado | Media-baja |
| H3. SSRF en la aplicación que robó credenciales de instancia | La app admite URL externas | Daría una sesión de rol, no de usuario IAM, y GuardDuty mostraría otro hallazgo | Baja para la entrada; posible en 10.0.2.45 |
| H4. Persona interna | Conocimiento del bucket | Nada lo apunta en la evidencia | Baja, no descartada |

Se elige H1 porque explica más hechos con menos supuestos. **La confirma o descarta** el evento `ConsoleLogin`: usuario y campo `MFAUsed`.

## Recorrido del ataque

Las flechas indican orden temporal, no autoría: la línea de tiempo no identifica quién ejecutó cada acción.

```mermaid
flowchart TD
  A["T-48 h: aviso de credenciales comprometidas"] -.sin acción documentada.-> B
  B["T+00:00 Consola desde Tor<br/>usuario IAM sin identificar"] --> C["T+00:15 CreateLoginProfile<br/>svc-monitoring"]
  C --> D["T+00:22 AdministratorAccess"]
  D --> E["T+00:35 387 GetObject<br/>fleetpay-prod-drivers"]
  E --> F["T+00:58 12 kms:Decrypt"]
  E -.preparación inferida.-> G["10.0.2.45"]
  G --> H["T+01:10 a T+01:48<br/>~49 GB hacia Tor"]
  D --> I["T+01:40 definición ECS<br/>attacker/exfil"]
  D --> J["T+01:45 DeleteTrail<br/>bloqueado por SCP"]
  D -.relación por confirmar.-> K["T+01:50 exfiltración DNS<br/>i-0abc1234def56789"]
```

**Tramo sin explicar:** cómo obtuvo el atacante control de 10.0.2.45. Como administrador pudo usar SSM, lanzar la instancia o modificarla. Hay que buscarlo en CloudTrail.

## Por qué fallaron los controles

| Control | Qué pasó | Fallo de fondo |
|---|---|---|
| Aviso de inteligencia | Llegó 48 h antes | No consta que se rotaran credenciales; por confirmar si había procedimiento y responsable |
| MFA | No impidió la entrada | Ausente, no obligatorio o eludido; por confirmar |
| Mínimo privilegio | Una identidad comprometida cambió a otro usuario; se infiere que fue la inicial | Permisos IAM sin límite (permission boundary) |
| GuardDuty | Detectó a T+00:00; el equipo recibió la alerta a T+02:00 | El hallazgo es de severidad **Medium** por defecto: queda fuera de una alarma solo para HIGH |
| CloudTrail | Registró los cambios IAM, las lecturas de S3 y los descifrados | No consta ninguna alarma sobre esos eventos |
| Cifrado con KMS | No protegió los datos | Protege de quien no tiene permiso; un administrador lo tiene |
| Red | Permitió 49 GB a una salida Tor | Egreso abierto a Internet desde una subred interna |
| ECS | Aceptó una imagen pública ajena | Sin restricción de registros |
| **SCP** | **Bloqueó `DeleteTrail`** | Funcionó: es el único control que resistió a un administrador, porque estaba fuera de su cuenta. Falta comprobar si cubría `StopLogging`, `UpdateTrail` y `PutEventSelectors` |

**Lección:** ante un administrador comprometido solo resisten los controles externos a la cuenta.

## Fallo y control que lo aborda

Rutas dentro de `infra/modules/security-baseline/modules/`.

| Fallo | Control | Módulo | Efecto |
|---|---|---|---|
| Anti-forense | SCP de protección y alarma de cambios en el trail | `iam`, `logging` | La alarma detecta. La SCP previene **solo si está asociada** a la cuenta o a su OU (`scp_target_ids`) |
| `AdministratorAccess` adjuntada | La misma SCP deniega adjuntarla | `iam` | Previene, con la misma condición |
| Escalada IAM sin aviso | Metric filter y alarma de cambios IAM | `logging` | Detecta |
| Descarga masiva registrada, pero sin alerta | Eventos de datos S3 en CloudTrail y alarma de lectura masiva; regla Sigma 4 en el SIEM | `logging` | Detecta |
| Salida a Internet sin límite | Subredes por capa, egreso restringido y endpoints privados | `network` | Previene |
| Hallazgos sin destinatario | GuardDuty multirregión hacia SNS | `detection` | Detecta |
| IP conocida sin alertar | Threat Intel Set | `detection` | Detecta |
| Robo de credenciales de instancia | IMDSv2 obligatorio | `iam` | Previene |
| Borrado de evidencias | Object Lock COMPLIANCE | `storage` | Previene |
| MFA y contraseñas | Reglas de Config y política de contraseñas | `config`, `iam` | Detecta; **no impone** MFA a usuarios IAM |

Crear la SCP no protege nada por sí solo: sin asociarla no tiene efecto, y nunca lo tiene sobre la cuenta de administración.

**No lo resuelve Terraform:** eliminar usuarios IAM humanos (IAM Identity Center), responder avisos de terceros y tener guardia. Son procesos y están en el [plan de remediación](plan-remediacion.md).

## Evidencia que falta

1. Usuario IAM del hallazgo inicial, campo `MFAUsed` de su `ConsoleLogin` y `userIdentity` de `CreateLoginProfile` y `AttachUserPolicy`.
2. Hora absoluta de T+00:00.
3. `sourceIPAddress`, identidad y `bytesTransferredOut` de los 387 `GetObject`.
4. `encryptionContext` de los 12 `Decrypt`.
5. Instancia o tarea detrás de 10.0.2.45 y acceso previo del atacante.
6. Si la definición de tarea llegó a ejecutarse.
7. Actividad de las 48 horas anteriores a T0 (`HUNT_START` en el playbook).
8. Contenido real de los objetos descargados: titulares y tipos de datos.
