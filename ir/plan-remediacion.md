# Plan de remediación posterior al incidente

**Esfuerzo** en días-persona, estimación inicial que debe validar cada área: **S** = hasta 2 · **M** = 3 a 10 · **L** = más de 10.
**Prioridad:** P1 = impide que se repita o es obligación legal; empieza al contener. P2 = reduce impacto o tiempo de detección. P3 = madurez del programa.

## P1

| # | Acción | Causa que corrige | Esfuerzo | Responsable | Criterio de cierre |
|---|---|---|---|---|---|
| 1 | Identificar la identidad inicial y cerrar los criterios del playbook | Atacante posiblemente dentro | S | Seguridad | Lista de contención completa |
| 2 | Informe a la SIC y decisión sobre aviso a titulares | Ley 1581, art. 17 lit. n | M | Legal / Protección de Datos | Radicado de la SIC |
| 3 | Rotar claves IAM, secretos y credenciales de BD alcanzables | Credenciales expuestas | M | Plataforma | Ninguna credencial anterior a T0 activa |
| 4 | MFA obligatorio en todo acceso humano, impuesto por política | Entrada solo con contraseña | S | Seguridad | Regla de Config conforme; acceso sin MFA denegado |
| 5 | Eliminar el acceso a consola de cuentas de servicio y prohibirlo con SCP | Puerta trasera en `svc-monitoring` | S | Seguridad / Plataforma | `CreateLoginProfile` denegado en prueba |
| 6 | Ampliar la SCP a `StopLogging`, `UpdateTrail` y `PutEventSelectors`, y asociarla a la OU de producción | Anti-forense | S | Seguridad | Las cuatro acciones denegadas en prueba desde la cuenta |
| 7 | Avisar por hallazgos de acceso IAM **también con severidad Medium**, con guardia asignada | Alerta sin respuesta | S | Seguridad | Simulacro con acuse dentro del objetivo |
| 8 | Restringir la salida a Internet desde subredes internas | 49 GB hacia Tor | M | Plataforma | Destino no permitido bloqueado en prueba |

## P2

| # | Acción | Causa que corrige | Esfuerzo | Responsable | Criterio de cierre |
|---|---|---|---|---|---|
| 9 | Migrar usuarios IAM humanos a IAM Identity Center | Credenciales permanentes | L | Plataforma / TI | Cero usuarios IAM humanos |
| 10 | Permission boundaries y revisión de privilegios IAM | Escalada en 22 minutos | M | Seguridad / Plataforma | Prueba de escalada fallida |
| 11 | Reglas Sigma en el SIEM y alarma por volumen de lectura en S3 | Descarga masiva sin aviso | M | Seguridad | Alerta en simulacro |
| 12 | Clasificar y minimizar los datos de conductores; definir retención | Volumen expuesto | L | Dueño del dato / Protección de Datos | Inventario aprobado |
| 13 | Política de bucket que solo admita los roles de la aplicación | Un administrador lee todo | S | Plataforma | Lectura con otro rol denegada |
| 14 | ECS solo con imágenes de ECR propio y firmadas | Imagen ajena | M | Plataforma / Desarrollo | Registro externo rechazado |
| 15 | DNS Firewall en todas las VPC | Exfiltración por DNS | S | Plataforma | Dominio de prueba bloqueado |

## P3

| # | Acción | Causa que corrige | Esfuerzo | Responsable | Criterio de cierre |
|---|---|---|---|---|---|
| 16 | Cuenta de seguridad separada para logs y evidencia | Controles dentro de la cuenta atacada | L | Seguridad / Plataforma | Logs fuera del alcance de la cuenta productiva |
| 17 | Procedimiento para avisos de terceros, con plazo de respuesta | 48 horas sin acción documentada | S | Seguridad | Procedimiento probado |
| 18 | Contención automática para hallazgos críticos | Reacción manual lenta | L | Seguridad | Aislamiento automático en simulacro |
| 19 | Simulacros periódicos del playbook, con Legal y Dirección | Falta de práctica | M | Seguridad | Acta con mejoras |
| 20 | Integrar el incidente en la gestión de riesgos ISO 27001 | Programa inmaduro | M | Cumplimiento | Riesgos y controles actualizados |

## Medición

| Indicador | En este incidente | Objetivo |
|---|---|---|
| Primera señal → reacción | 120 min | 15 min |
| Aviso externo → rotación de credenciales | Más de 48 h, sin rotación documentada | 4 h |
| Accesos humanos con MFA | Desconocido | 100 % |
