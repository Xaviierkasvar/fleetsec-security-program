# Bitácora de uso de IA

Registro contemporáneo. Cada error se anota cuando ocurre, con la evidencia que lo reveló. Alimenta la sección «Reporte de IA» del README.

## Uso

| Fecha | Herramienta | Tarea concreta | Verificación |
|---|---|---|---|
| 2026-12-27 | Claude Code | Análisis del enunciado y plan por fases | Contraste con RIPEstat, Onionoo y documentación de AWS y GitHub |
| 2026-12-27 | Claude Code | Hooks de secretos y de mensajes de commit | `scripts/test-hooks.sh`: 6 casos ejecutados |
| 2026-12-27 | Claude Code (subagente DFIR) | IOCs, reglas Sigma, playbook, RCA y mapeo ATT&CK | 49 pruebas de reglas, ensayo del playbook en AWS simulado y revisión de cada documento |
| 2026-12-27 | Claude Code (subagente de nube) | Módulo Terraform, política Checkov y tabla de cumplimiento | Plan, pruebas, mutaciones y Checkov repetidos; números CIS y artículos de la Ley 1581 contrastados con fuentes |

## Errores detectados

| Fecha | Error | Cómo se detectó | Corrección |
|---|---|---|---|
| 2026-12-27 | **Verificación que siempre pasaba.** El playbook comprobaba con `! aws iam get-login-profile` que el usuario ya no tuviera consola, pero con `set -e` un comando negado no detiene el script: habría dado por contenido a un usuario todavía activo | Se investigó por qué la comprobación salía bien antes de contener nada | Condición explícita que falla, y 5 controles negativos en el ensayo que exigen que la verificación falle cuando debe |
| 2026-12-27 | El RCA y el resumen para la Dirección presentaban como hechos cosas que la línea de tiempo no dice («no había nadie asignado para reaccionar») | Revisión frase a frase contra los eventos recibidos | Redacción limitada a lo que consta, y lo demás marcado como pendiente de confirmar |
| 2026-12-27 | **La política propia de Checkov no se ejecutaba y el resultado era verde.** El ejemplo con SSH abierto a Internet parecía aprobado | La salida no mencionaba `CKV_FLEETSEC_1` | Carga corregida; la evidencia falla si la política no llega a ejecutarse |
| 2026-12-27 | El aviso de GuardDuty cubría solo HIGH, como pedía el enunciado, y se habría perdido el primer evento del incidente, que es Medium | El análisis del incidente contrastó la severidad en la documentación | Segunda regla para hallazgos de identidad y prueba de mutación |
