# Mapeo MITRE ATT&CK v14

IDs, nombres, tácticas y mitigaciones verificados contra los datos STIX de la versión 14.1 (`mitre/cti`, etiqueta `ATT&CK-v14.1`).

| ID | Técnica | Táctica | Manifestación | Mitigación ATT&CK | Control propuesto |
|---|---|---|---|---|---|
| T1078.004 | Valid Accounts: Cloud Accounts | Initial Access | Consola abierta con credenciales válidas, T+00:00 | M1032 MFA | MFA resistente a phishing, sin usuarios IAM humanos |
| T1090.003 | Proxy: Multi-hop Proxy | Command and Control | Acceso y salida por Tor | M1037 Filter Network Traffic | Egreso restringido, detección de salidas Tor |
| T1098.001 | Account Manipulation: Additional Cloud Credentials | Persistence | `CreateLoginProfile` sobre `svc-monitoring`, T+00:15 | M1026 Privileged Account Management | SCP que impide crear perfiles de consola (plan, acción 5) |
| T1098.003 | Account Manipulation: Additional Cloud Roles | Privilege Escalation | `AdministratorAccess` adjuntada, T+00:22 | M1018 User Account Management | Permission boundary, regla Sigma 1 |
| T1530 | Data from Cloud Storage | Collection | 387 `GetObject` en 8 min, T+00:35 | M1022 Restrict File and Directory Permissions | Política de bucket por rol, regla Sigma 4 |
| T1074.002 | Data Staged: Remote Data Staging | Collection | Posible preparación en 10.0.2.45 entre T+00:43 y T+01:10 (inferida) | Sin mitigación asignada | Egreso restringido, endpoint S3 con política |
| T1048.002 | Exfiltration Over Alternative Protocol: Asymmetric Encrypted Non-C2 Protocol | Exfiltration | ~49 GB hacia el puerto 443, T+01:10. Que sea TLS se infiere del puerto | M1057 Data Loss Prevention | Lista de destinos permitidos, alarma por volumen |
| T1048.003 | Exfiltration Over Alternative Protocol: Unencrypted Non-C2 Protocol | Exfiltration | Exfiltración por DNS, T+01:50 | M1037 Filter Network Traffic | DNS Firewall |
| T1610 | Deploy Container | Execution, Defense Evasion | Definición de tarea con imagen ajena, T+01:40. **Registro confirmado, ejecución no** | M1047 Audit | Solo ECR propio, `iam:PassRole` limitado |
| T1562.008 | Impair Defenses: Disable or Modify Cloud Logs | Defense Evasion | `DeleteTrail` bloqueado, T+01:45 | M1018 User Account Management | SCP ampliada y asociada a la cuenta, regla Sigma 2 |

## Notas

- **Descifrado con KMS (T+00:58):** se trata como parte de T1530. T1555.006 (Cloud Secrets Management Stores) solo aplicaría si se confirmara que descifró secretos.
- **Cambio de versión:** en ATT&CK 20.2, la vigente al redactar, T1562.008 ya no existe con ese ID: su equivalente es T1685.002 y la táctica Defense Evasion se dividió. Se usa v14 porque es la requerida. La validación de las reglas Sigma está fijada a esa versión para que no falle con datos más nuevos.
