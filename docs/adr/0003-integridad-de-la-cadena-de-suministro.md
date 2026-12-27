# ADR-0003: Fijar por hash las herramientas del pipeline

- Estado: aceptado
- Fecha: 2026-12-27

## Contexto
En marzo de 2026 un atacante reescribió etiquetas de `aquasecurity/trivy-action` y `setup-trivy` y publicó binarios maliciosos de Trivy (CVE-2026-33634, GHSA-69fq-xp46-6x23). Una etiqueta no garantiza el contenido.

## Decisión
Toda GitHub Action se fija por SHA completo, toda imagen por digest y todo binario se verifica con SHA-256. Se prefieren contenedores oficiales a Actions de terceros. El `GITHUB_TOKEN` tiene permisos mínimos por job.

## Alternativas descartadas
- **Etiquetas de versión:** son mutables.

## Consecuencias
Las actualizaciones son explícitas, mediante PR de Dependabot revisados.
