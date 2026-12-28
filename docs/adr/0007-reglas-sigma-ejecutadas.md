# ADR-0007: Probar las reglas de detección ejecutándolas

- Estado: aceptado
- Fecha: 2026-12-27

## Contexto
Una regla Sigma puede ser válida y no detectar nada, por un nombre de campo erróneo o un umbral mal aplicado. Validar la sintaxis no lo revela.

## Decisión
Cada regla se convierte a SQL con el backend SQLite de pySigma y se ejecuta contra eventos sintéticos que deben activarla y otros que no. Se incluyen los límites: 100 y 101 lecturas, 05:59 y 06:00, eventos denegados y búsquedas legítimas con apóstrofos.

## Alternativas descartadas
- **Solo `sigma check`:** comprueba el formato, no el comportamiento.
- **Un SIEM completo en contenedor:** más fiel, pero lento y pesado para cada cambio.

## Consecuencias
Las pruebas tardan alrededor de un segundo y corren en cada cambio. El comportamiento en otro SIEM depende de su propio backend y de cómo nombre los campos: hay que repetir la validación al adoptarlo.
