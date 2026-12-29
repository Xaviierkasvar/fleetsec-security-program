# Tabla de cumplimiento

**Criterio de estado.** Evalúa la configuración como código, no una cuenta en operación.

- **PASS:** lo demuestra el plan, una prueba o Checkov.
- **FAIL:** falta o es parcial.
- **N/A:** no se puede verificar sin una cuenta AWS o no se controla con Terraform.

Los números de CIS v1.4 se contrastaron con el [catálogo v1.4 de Prowler](https://github.com/prowler-cloud/prowler/blob/master/prowler/compliance/aws/cis_1.4_aws.json) y la [tabla de AWS Security Hub](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html). Los artículos de la Ley 1581, con su [texto oficial](https://www.alcaldiabogota.gov.co/sisjur/normas/Norma1.jsp?i=49981). Los controles ISO son del Anexo A de 27001:2022 y se listan al final.

| # | Control | CIS AWS v1.4 | ISO 27001:2022 | Ley 1581 de 2012 | Estado | Evidencia |
|---|---|---|---|---|---|---|
| 1 | Contraseñas de 14 caracteres | 1.8 | A.5.17 | Art. 4(g), 17(d) | PASS | test `iam` |
| 2 | Sin reutilizar las últimas 24 contraseñas | 1.9 | A.5.17 | Art. 4(g) | PASS | test `iam` |
| 3 | Rotación de contraseñas a 90 días | Retirado antes de v1.4 | A.5.17 | Art. 4(g) | PASS | test `iam` |
| 4 | Roles ECS sin comodines en las acciones ni AdministratorAccess | 1.16 | A.5.15, A.8.2 | Art. 4(f), 4(h) | PASS | test `compute`, mutación `iam-comodin`, plan |
| 5 | Access Analyzer en todas las regiones | 1.20 | A.5.18 | Art. 4(f) | PASS | plan |
| 6 | S3 cifrado con CMK, salvo `access-logs`, que solo admite SSE-S3 | 2.1.1 | A.8.24 | Art. 4(g), 17(d) | PASS | test `storage` |
| 7 | S3 rechaza tráfico sin TLS | 2.1.2 | A.8.24 | Art. 4(g) | PASS | test `storage` |
| 8 | S3 sin acceso público, en cuenta y en bucket | 2.1.5 | A.5.15, A.8.3 | Art. 4(f) | PASS | test `storage` |
| 9 | Cifrado EBS por defecto | 2.2.1 | A.8.24 | Art. 4(g) | PASS | plan |
| 10 | RDS cifrado con CMK | 2.3.1 | A.8.24 | Art. 4(g), 17(d) | PASS | test `database` |
| 11 | CloudTrail en todas las regiones | 3.1 | A.8.15 | Art. 17(d) | PASS | test `logging`, mutación `trail-una-region` |
| 12 | Validación de archivos de CloudTrail | 3.2 | A.5.28, A.8.15 | Art. 17(d) | PASS | test `logging` |
| 13 | CloudTrail integrado con CloudWatch | 3.4 | A.8.16 | Art. 17(n) | PASS | plan |
| 14 | AWS Config en todas las regiones | 3.5 | A.8.9 | Art. 17(d) | PASS | test `config`, plan. Regiones opt-in: añadirlas si se activan |
| 15 | Access logging en el bucket de CloudTrail | 3.6 | A.8.15 | Art. 17(d) | PASS | test `storage` |
| 16 | CloudTrail cifrado con CMK | 3.7 | A.8.24 | Art. 4(g) | PASS | test `logging` |
| 17 | Rotación anual de CMK | 3.8 | A.8.24 | Art. 4(g) | PASS | test `kms`, mutación `kms-sin-rotacion` |
| 18 | VPC Flow Logs | 3.9 | A.8.15, A.8.20 | Art. 17(d) | PASS | test `network` |
| 19 | Registro de lecturas y escrituras de objetos en el bucket de datos | 3.10, 3.11 | A.8.15 | Art. 4(f), 17(n) | PASS | test `logging` |
| 20 | Alarmas: root, IAM, CloudTrail, CMK, SG | 4.3, 4.4, 4.5, 4.7, 4.10 | A.8.16 | Art. 17(n) | PASS | test `logging` |
| 21 | Resto de alarmas de la sección 4 | 4.1, 4.2, 4.6, 4.8, 4.9, 4.11 a 4.15 | A.8.16 | Art. 17(n) | PASS | plan |
| 22 | NACL sin 22 ni 3389 desde Internet, en la capa data | 5.1 | A.8.20, A.8.22 | Art. 4(g) | PASS | test `network` |
| 23 | NACL sin 22 ni 3389 desde Internet, en public y app | 5.1 | A.8.20 | Art. 4(g) | PASS | test `network` |
| 24 | SG sin 22 ni 3389 desde Internet | 5.2 | A.8.20 | Art. 4(g) | PASS | `CKV_FLEETSEC_1`, mutación `sg-abierto` |
| 25 | SG por defecto sin reglas | 5.3 | A.8.20 | Art. 4(g) | PASS | plan |
| 26 | Evidencias inmutables | Sin equivalente | A.5.28, A.8.15 | Art. 17(d), 17(n) | PASS | test `storage`, mutación `object-lock-governance` |
| 27 | RDS privado, Multi-AZ y con 7 días de backup | Sin equivalente | A.8.13, A.8.14 | Art. 4(g), 17(d) | PASS | test `database`, mutación `rds-publico` |
| 28 | Credencial de RDS rotada cada 30 días | Sin equivalente | A.5.17 | Art. 4(g) | PASS | test `database` |
| 29 | GuardDuty multirregión con aviso HIGH+ y MEDIUM de identidad | Sin equivalente | A.5.7, A.8.16 | Art. 17(n) | PASS | test `detection`, mutación `guardduty-solo-high` |
| 30 | WAF con SQLi y KnownBadInputs en BLOCK | Sin equivalente | A.8.20, A.8.26 | Art. 4(g) | PASS | test `waf_cloudfront` |
| 31 | Root sin claves de acceso | 1.4 | A.8.2 | Art. 4(f) | N/A | Regla de Config definida. El estado real depende de la cuenta |
| 32 | MFA en root | 1.5 | A.8.5 | Art. 4(f) | N/A | Regla de Config definida. Se activa a mano |
| 33 | Security Hub ≥ 80 % en FSBP y CIS v1.4 | Transversal | A.5.36 | Art. 17(d) | N/A | Estándares habilitados. El puntaje **no es verificable sin cuenta** |
| 34 | Copia de datos en otra región | Sin equivalente | A.8.14 | Art. 26 | FAIL | Decisión consciente: exige analizar antes la transferencia internacional |
| 35 | Caché con TLS obligatorio, token y cifrado con CMK | Sin equivalente | A.8.24, A.5.17 | Art. 4(g) | PASS | test `cache`, mutación `cache-sin-tls` |

**Resultado:** 31 PASS, 1 FAIL, 3 N/A.

## Ley 1581: artículos usados

| Artículo | Contenido resumido |
|---|---|
| 4(f) | Acceso y circulación restringida |
| 4(g) | Seguridad: medidas técnicas para evitar pérdida, consulta o acceso no autorizado |
| 4(h) | Confidencialidad |
| 17(d) | El responsable conserva la información bajo condiciones de seguridad |
| 17(n) | El responsable informa a la autoridad de las violaciones a los códigos de seguridad cuando haya riesgo para la información de los titulares |
| 26 | Prohíbe transferir datos a países sin nivel adecuado de protección, salvo excepciones |

## ISO 27001:2022: controles usados

Código y nombre en inglés, confirmados los 18 en el [catálogo ISO 27001:2022 de Prowler](https://github.com/prowler-cloud/prowler/blob/master/prowler/compliance/aws/iso27001_2022_aws.json). El tema de cada código coincide además con el catálogo de [Open Security Architecture](https://opensecurityarchitecture.org/frameworks/iso-27001-2022). Son fuentes secundarias: la norma es de pago y no se consultó. La traducción es propia, no la oficial.

| Código | Nombre | Traducción |
|---|---|---|
| A.5.7 | Threat intelligence | Inteligencia de amenazas |
| A.5.15 | Access control | Control de acceso |
| A.5.17 | Authentication information | Información de autenticación |
| A.5.18 | Access rights | Derechos de acceso |
| A.5.28 | Collection of evidence | Recopilación de evidencias |
| A.5.36 | Compliance with policies, rules and standards for information security | Cumplimiento de políticas, reglas y normas |
| A.8.2 | Privileged access rights | Derechos de acceso privilegiado |
| A.8.3 | Information access restriction | Restricción del acceso a la información |
| A.8.5 | Secure authentication | Autenticación segura |
| A.8.9 | Configuration management | Gestión de la configuración |
| A.8.13 | Information backup | Copias de seguridad |
| A.8.14 | Redundancy of information processing facilities | Redundancia de instalaciones de procesamiento |
| A.8.15 | Logging | Registro de eventos |
| A.8.16 | Monitoring activities | Actividades de seguimiento |
| A.8.20 | Network security | Seguridad de redes |
| A.8.22 | Segregation of networks | Segregación de redes |
| A.8.24 | Use of cryptography | Uso de criptografía |
| A.8.26 | Application security requirements | Requisitos de seguridad de aplicaciones |

La configuración técnica apoya estas obligaciones, no las agota: faltan política de tratamiento, autorizaciones y registro de bases de datos.
