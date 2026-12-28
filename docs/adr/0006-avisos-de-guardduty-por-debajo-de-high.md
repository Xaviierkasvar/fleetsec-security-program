# ADR-0006: Avisar hallazgos de identidad de severidad Medium

- Estado: aceptado
- Fecha: 2026-12-27

## Contexto
El requisito pide avisar por SNS los hallazgos HIGH o superiores. El primer evento del incidente, `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B`, es de severidad Medium por defecto. Cumplir solo el requisito habría dejado sin aviso el momento en que todavía se podía evitar la fuga: faltaban 35 minutos para la descarga.

## Decisión
Dos reglas de EventBridge que no se solapan: una para todo hallazgo con severidad 7 o mayor, y otra para hallazgos sobre identidades IAM con severidad de 4 a menos de 7.

## Alternativas descartadas
- **Solo HIGH+:** cumple la letra y no habría servido en este incidente.
- **Todo Medium:** genera ruido y acaba ignorándose.

## Consecuencias
Hay más avisos que atender, limitados a identidades. Sin una guardia que responda, el aviso no cambia el resultado: por eso el plan de remediación incluye esa asignación como P1.
