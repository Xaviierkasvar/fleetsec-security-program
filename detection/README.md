# Reglas de detección Sigma

| Archivo | Detecta | Nivel |
|---|---|---|
| `01_aws_admin_policy_off_hours_utc.yml` | `AdministratorAccess` adjuntada a un usuario IAM, 00:00-05:59 UTC | high |
| `01b_aws_admin_policy_off_hours_colombia.yml` | Lo mismo, 00:00-05:59 en Colombia (05:00-10:59 UTC) | high |
| `02_aws_cloudtrail_delete_attempt.yml` | Intento de `DeleteTrail`, permitido o denegado | critical |
| `03_app_sql_injection_query.yml` | Patrones de inyección SQL en `query`, o `sqli_suspect` en `true` | high |
| `04_aws_s3_bulk_getobject.yml` | Más de 100 `GetObject` en 5 min por identidad y bucket | high |

**Horario.** El enunciado pide 00:00-06:00 UTC, que en Colombia son las 19:00-01:00: incluye parte de la tarde y deja fuera casi toda la madrugada local. La regla 1 cumple el requisito; la 1b cubre la madrugada real. Las 06:00 en punto quedan fuera.

## Prueba

```bash
detection/tests/run.sh
```

Requiere `uv`. Valida las reglas con `sigma check`, las convierte a SQL con pySigma y las ejecuta en SQLite sobre eventos sintéticos positivos y negativos. Incluye límites: 05:59:59 frente a 06:00:00, 100 frente a 101 lecturas, eventos denegados y búsquedas legítimas con apóstrofo.

Las etiquetas ATT&CK se validan contra la versión 14.1, fijada en `tests/attack-v14.1-extract.json`. Se regenera con `python sigma_check.py --refresh`.

## Requisitos de datos

- Reglas 1 y 2: CloudTrail de gestión en todas las regiones.
- Regla 3: logs JSON de la aplicación con `query` decodificada y `sqli_suspect`, el indicador que la aplicación calcula antes de redactar.
- Regla 4: **eventos de datos S3** en CloudTrail; no vienen activados por defecto.

## Límites conocidos

- La regla 1 no cubre `AttachGroupPolicy`, `AttachRolePolicy`, `PutUserPolicy` ni políticas propias equivalentes a administrador. Las alarmas de cambios IAM de Terraform sí avisan de esos cambios.
- La regla 2 no cubre `StopLogging` ni `UpdateTrail`, que también cubre la alarma de Terraform.
- La regla 3 solo ve la cadena de consulta: no detecta inyección en el cuerpo. La doble codificación solo la cubre `sqli_suspect`. Es detección, no protección; la protección es la consulta parametrizada.
- La regla 4 se elude descargando despacio o con varias identidades.
- La sintaxis de `|hour` y de correlación depende del backend. Está probada en SQLite; otro SIEM exige repetir la prueba.
