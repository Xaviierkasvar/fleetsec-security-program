# Bitácora de uso de IA

Registro contemporáneo. Cada error se anota cuando ocurre, con la evidencia que lo reveló. Alimenta la sección «Reporte de IA» del README.

## Uso

| Fecha | Herramienta | Tarea concreta | Verificación |
|---|---|---|---|
| 2026-12-27 | Claude Code | Análisis del enunciado y plan por fases | Contraste con RIPEstat, Onionoo y documentación de AWS y GitHub |
| 2026-12-27 | Claude Code | Hooks de secretos y de mensajes de commit | `scripts/test-hooks.sh`: 6 casos ejecutados |
| 2026-12-27 | Claude Code (subagente backend) | API segura y sus pruebas por hallazgo | 349 pruebas contra PostgreSQL 17 y Redis, repetidas en una segunda ejecución; 52 mutaciones; dos revisiones independientes |
| 2026-12-27 | Claude Code (subagente DFIR) | IOCs, reglas Sigma, playbook, RCA y mapeo ATT&CK | 49 pruebas de reglas, ensayo del playbook en AWS simulado y revisión de cada documento |
| 2026-12-27 | Claude Code (subagente de nube) | Módulo Terraform, política Checkov y tabla de cumplimiento | Plan, pruebas, mutaciones y Checkov repetidos; números CIS y artículos de la Ley 1581 contrastados con fuentes |

## Errores detectados

| Fecha | Error | Cómo se detectó | Corrección |
|---|---|---|---|
| 2026-12-27 | El límite de login restaba un intento tras un acceso correcto sin comprobar que el contador siguiera vivo: si la ventana expiraba en medio, quedaba un valor negativo sin caducidad y esa IP ganaba intentos extra | Revisión del código antes de integrarlo | `DECR` atómico solo si la clave existe (`app/fleetsec/ratelimit.py`) |
| 2026-12-27 | La regla que oculta cédulas en los logs no reconocía el número pegado a letras (`CC1023456789`), así que habría salido en claro | Revisión del patrón frente a formatos reales | Delimitar solo por dígitos y cubrirlo con pruebas (V-08) |
| 2026-12-27 | Una prueba de SSRF usaba un host que ella misma había puesto en la lista permitida, así que no probaba lo que decía | La prueba falló al ejecutarla | Usar una dirección fuera de la lista |
| 2026-12-27 | **Error de seguridad con afirmación falsa.** El subagente del laboratorio informó «usuario no root», pero el Dockerfile no tenía `USER`: el contenedor con ejecución remota de comandos corría como root | La evidencia de su propio PoC mostraba `uid=0(root)`; se contrastó con el Dockerfile antes de integrar | Usuario sin privilegios y comprobación del uid en ejecución. Regla desde entonces: ninguna afirmación de seguridad se acepta sin la salida que la prueba |
| 2026-12-27 | El laboratorio usaba `motoserver/moto:latest`, justo lo que el enunciado prohíbe | Lectura del Compose en la revisión | Versión concreta con digest |
| 2026-12-27 | V-10 usaba la clave AWS de ejemplo de la documentación, que Gitleaks ignora por diseño: el control parecía limpio sin estar probado | Gitleaks respondió «no leaks found» ante un secreto deliberado | Clave ficticia aleatoria, detectada y registrada por huella exacta |
| 2026-12-27 | **Verificación que siempre pasaba.** El playbook comprobaba con `! aws iam get-login-profile` que el usuario ya no tuviera consola, pero con `set -e` un comando negado no detiene el script: habría dado por contenido a un usuario todavía activo | Se investigó por qué la comprobación salía bien antes de contener nada | Condición explícita que falla, y 5 controles negativos en el ensayo que exigen que la verificación falle cuando debe |
| 2026-12-27 | El RCA y el resumen para la Dirección presentaban como hechos cosas que la línea de tiempo no dice («no había nadie asignado para reaccionar») | Revisión frase a frase contra los eventos recibidos | Redacción limitada a lo que consta, y lo demás marcado como pendiente de confirmar |
| 2026-12-27 | **199 pruebas en verde y la aplicación se caía con una petición.** El filtro que oculta datos personales en los logs tenía una expresión regular de coste cuadrático: `GET /health?q=` con 60.000 letras la congelaba 54 s sin autenticación. Además, 38 altas y accesos simultáneos agotaban la memoria | Revisión independiente con el encargo de romper los controles, no de confirmar que funcionaban | Expresiones acotadas, tamaño máximo de URL, límite de cálculos simultáneos de contraseñas y una prueba por fallo |
| 2026-12-27 | Cinco controles se podían quitar sin que fallara ninguna prueba | Mutaciones: retirar cada control en una copia y ejecutar la suite | Una prueba nueva por control, verificada con el control retirado |
| 2026-12-27 | **Evidencia falsa de bloqueo.** El PoC de datos personales en logs leía siempre el contenedor del laboratorio, también al atacar la aplicación segura: «bloqueado» era el único resultado posible | Lectura del código del PoC al revisar un 14 de 14 | El PoC lee los logs del objetivo atacado y exige encontrar su propia petición antes de concluir |
| 2026-12-27 | El informe VAPT afirmaba que el SSRF fue el vector del incidente; el RCA le asigna confianza baja | Contraste entre documentos de dos agentes distintos | Corregido en el informe |
| 2026-12-27 | **La política propia de Checkov no se ejecutaba y el resultado era verde.** El ejemplo con SSH abierto a Internet parecía aprobado | La salida no mencionaba `CKV_FLEETSEC_1` | Carga corregida; la evidencia falla si la política no llega a ejecutarse |
| 2026-12-27 | El aviso de GuardDuty cubría solo HIGH, como pedía el enunciado, y se habría perdido el primer evento del incidente, que es Medium | El análisis del incidente contrastó la severidad en la documentación | Segunda regla para hallazgos de identidad y prueba de mutación |
| 2026-12-27 | Con `mem_limit` y sin `memswap_limit`, Docker añadía swap y ocultaba el agotamiento de memoria: el contenedor parecía resistir 38 logins simultáneos | Repetir la prueba sin swap: el contenedor se reinició | Cuatro hashes simultáneos como máximo y swap desactivado |
| 2026-12-27 | La consulta se decodificaba entera antes de ocultar datos: `password=abc%20SEGUNDA` dejaba `SEGUNDA` en el log | Revisión independiente | Cada parámetro se procesa por separado |
| 2026-12-27 | La redacción podía borrar también el ataque: una inyección dentro de `token=` quedaba invisible para la regla Sigma 3 | Revisión del contrato entre aplicación y detección | Campo `sqli_suspect`, calculado antes de redactar, y prueba que falla sin él |
| 2026-12-27 | De la conexión TLS a la base de datos solo se probaban los rechazos: una configuración que nunca conectara habría pasado | Revisión de las propias pruebas | Caso positivo contra PostgreSQL con TLS real |
| 2026-12-27 | El límite de login se anulaba rotando direcciones dentro de una misma red IPv6: 200 intentos sin un solo bloqueo | Segunda revisión independiente, contra la app en marcha | Los contadores agrupan IPv6 por /64 |
| 2026-12-27 | Unas 1.000 conexiones a medio enviar dejaban la API sin servicio, y 291 pruebas en verde no lo mostraban | Segunda revisión independiente | Plazos de recepción y límite de concurrencia |
| 2026-12-27 | El comando de los PoC solo funcionaba la primera vez: la segunda fallaba al crear su entorno virtual | Repetirlos sobre la versión final | `--allow-existing` y objetivos `make` |
| 2026-12-28 | **353 pruebas locales no podían ver este fallo.** En AWS, el primer usuario tras un arranque recibía un error 500: la primera conexión con identidad IAM tardaba más que el plazo de 5 s | Despliegue real: cuatro comprobaciones de `verify` en rojo | La conexión se abre antes de aceptar tráfico y el plazo sube a 15 s |
| 2026-12-28 | Se dio por buena la imagen con «0 CRITICAL» de Trivy. El análisis de ECR halló dos, en Perl: Trivy sigue la severidad de Debian, que los puntúa como MEDIUM | Comparar dos escáneres | Perl y las utilidades de montaje, que la aplicación no usa, se retiran de la imagen |
| 2026-12-28 | El informe VAPT afirmaba que la clave AWS filtrada se usó contra el AWS simulado, pero la evidencia guardada mostraba un error de conexión y el PoC decía EXPLOTADO | Lectura de la evidencia, no del resumen | Puerto corregido; sin ese uso, el resultado es ERROR |
| 2026-12-28 | Dos PoC daban un veredicto que no demostraban. V-10 decía EXPLOTADO, pero el laboratorio aceptaba cualquier firma y moto, cualquier credencial. V-08 podía decir BLOQUEADO con los logs de otra petición | Revisión independiente que repitió los ataques con claves inventadas y logs ajenos | Controles negativos dentro de cada PoC y límite de moto declarado en el informe |
| 2026-12-27 | Cuatro evasiones de los gates del pipeline: un `trivy.yaml` en el repositorio, un secreto en un commit de fusión, código en carpetas que Semgrep omite por defecto y dos cuentas de la misma persona en break-glass | Revisión independiente con un ataque por gate | Configuración fija, análisis de fusiones, lista explícita de archivos y recuento por persona |
