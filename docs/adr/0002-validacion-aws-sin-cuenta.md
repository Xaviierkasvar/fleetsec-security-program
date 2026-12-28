# ADR-0002: Validar la infraestructura AWS sin cuenta real

- Estado: aceptado. El [ADR-0009](0009-despliegue-real-desechable.md) lo complementa con un despliegue real
- Fecha: 2026-12-27

## Contexto
La prueba no requiere cuenta AWS, pero sí `terraform plan` sin errores. LocalStack exige token de autenticación desde marzo de 2026.

## Decisión
El provider usa credenciales ficticias y omite sus validaciones. No hay data sources que consulten la API: cuenta, zonas y prefix lists son variables. Las invariantes se prueban con `terraform test` y `mock_provider`, y Checkov analiza el código.

## Alternativas descartadas
- **LocalStack:** añade una cuenta y un secreto para quien evalúa.
- **Cuenta AWS real:** coste y exposición innecesarios.

## Consecuencias
Un plan offline no detecta errores que solo aparecen al aplicar (cuotas, permisos, nombres ocupados). Los controles que dependen de una cuenta activa, como el puntaje de Security Hub, se declaran no verificables.
