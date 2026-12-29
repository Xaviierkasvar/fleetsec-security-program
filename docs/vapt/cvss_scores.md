# Puntajes CVSS v3.1 (calculados con la librería `cvss`)

Generado por `cvss_scores.py`, que **verifica** que el vector de referencia reproduce
exactamente el puntaje del enunciado. El vector contextual refleja la explotación real
en FleetSec (register/login públicos → PR:N; resto → PR:L).

| ID | Hallazgo | Vector de referencia | Ref. | Vector contextual | Contextual | Motivo de la diferencia |
|----|----------|----------------------|------|-------------------|------------|-------------------------|
| V-01 | SQL Injection | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 (High) | La referencia (9.8) asume el endpoint sin autenticar; en FleetSec la búsqueda exige token de conductor (PR:L → 8.8). |
| V-02 | JWT alg:none | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 9.1 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 9.1 (Critical) | Coinciden: forjar el token no requiere autenticación (PR:N). |
| V-03 | SSRF | `AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:L` | 8.8 | `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` | 7.7 (High) | La referencia (8.8) solo se reproduce con UI:R e impacto en I/A; en FleetSec lo dispara un usuario autenticado sin víctima (PR:L, UI:N) y el impacto demostrado es de confidencialidad: las credenciales robadas (7.7). Lo que permitieran hacer después depende del rol. |
| V-04 | XXE | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L` | 8.6 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 (Medium) | La referencia (8.6) asume sin autenticar con impacto en integridad; aquí la importación exige token (PR:L) y solo se demostró lectura de archivos (6.5). |
| V-05 | Mass assignment | `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | 8.1 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` | 8.2 (High) | El registro es público (PR:N en ambos). La referencia (8.1) solo se reproduce con AC:H e impacto total; el rol de administrador da lectura de los datos de todos los usuarios (C:H) y el atacante solo altera su propio privilegio (I:L), sin complejidad añadida (8.2). |
| V-06 | Path traversal | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 (Medium) | La referencia (7.5) asume sin autenticar; la descarga exige token de conductor (PR:L → 6.5). |
| V-07 | Falta de rate limiting | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 (High) | Coinciden: el login es público (PR:N); la fuerza bruta lleva a toma de cuenta (C:H). |
| V-08 | Logging de PII | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | `AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N` | 4.4 (Medium) | La referencia (7.5) asume acceso de red; leer los logs exige acceso local privilegiado (AV:L/PR:H → 4.4). El impacto Ley 1581 se mantiene alto y así se reporta. |
| V-09 | IDOR | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 (Medium) | Coinciden: requiere un token de conductor (PR:L) para leer datos de otro titular (C:H). |
| V-10 | Credenciales embebidas | `AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H` | 9.0 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 9.1 (Critical) | La referencia (9.0) solo se reproduce con AC:H, cambio de ámbito e impacto total; el contexto real es suplantación de admin con la clave del repositorio (9.1). |
| X-01 | Inyección de comandos | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 (High) | Hallazgo adicional: RCE autenticado. |
| X-02 | Deserialización insegura | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 (High) | Hallazgo adicional: RCE vía pickle. |
| X-03 | Autorización ausente | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 (Medium) | Hallazgo adicional: un conductor lee la PII de todos. |
| X-04 | CORS permisivo | `AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` | 3.1 | `AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` | 3.1 (Low) | Hallazgo adicional: exige que la víctima visite un sitio malicioso (UI:R). Impacto bajo, porque la sesión va en una cabecera que el navegador no envía solo; con sesión en cookies sería alto. |
