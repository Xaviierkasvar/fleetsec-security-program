# ADR-0004: Separar los registros en cuatro buckets

- Estado: aceptado
- Fecha: 2026-12-27

## Contexto
El requisito pide un bucket de logs con Object Lock en modo COMPLIANCE. AWS Config no entrega a buckets con retención por defecto, y los access logs de S3 tampoco. Un único bucket inmutable pasaría `terraform plan` y dejaría de recibir registros al operar, sin un error visible en el código.

## Decisión
CloudTrail y VPC Flow Logs van al bucket de evidencias, con Object Lock COMPLIANCE. AWS Config y los access logs tienen buckets propios, sin retención por defecto. Los datos de la aplicación quedan aparte.

## Alternativas descartadas
- **Un solo bucket inmutable:** incompatible con dos de los servicios que escriben en él.
- **Object Lock en modo GOVERNANCE:** un administrador comprometido con el permiso adecuado puede saltarlo. El incidente analizado tuvo justo ese perfil de atacante.

## Consecuencias
- Los registros con valor forense no los puede borrar nadie durante la retención, tampoco root. Un error en el plazo no se puede corregir: la variable admite entre 90 y 3650 días. Solo un entorno desechable puede bajar a 1 día, con `allow_short_object_lock`.
- Config y los access logs no son inmutables. Se protegen con cifrado, versionado y políticas de acceso.
- No hay documentación que confirme la entrega de Flow Logs a un bucket con retención por defecto. El despliegue real del 2026-12-28 no lo comprobó y su bucket ya se eliminó: sigue pendiente de verificar.
