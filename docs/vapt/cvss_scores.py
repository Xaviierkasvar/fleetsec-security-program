"""Puntajes CVSS v3.1 calculados con la librería `cvss`.

Por cada hallazgo se dan DOS vectores calculados:

- `ref`  el vector que reproduce EXACTAMENTE el puntaje de referencia del
         enunciado (el script lo verifica con una aserción).
- `ctx`  el vector contextual: la explotación real en FleetSec, teniendo en
         cuenta que /auth/register y /auth/login son públicos (PR:N) mientras que
         el resto de endpoints exige un token de conductor (PR:L).

La diferencia entre ambos se explica en `motivo`. No se deforma ningún vector:
donde el número de referencia solo se reproduce con una métrica discutible
(p. ej. AC:H o UI:R), se dice explícitamente.
"""
from cvss import CVSS3

P = "CVSS:3.1/"

FINDINGS = {
    "V-01": ("SQL Injection",
             "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
             "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
             "La referencia (9.8) asume el endpoint sin autenticar; en FleetSec la búsqueda exige token de conductor (PR:L → 8.8)."),
    "V-02": ("JWT alg:none",
             "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
             "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
             "Coinciden: forjar el token no requiere autenticación (PR:N)."),
    "V-03": ("SSRF",
             "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:L",
             "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
             "La referencia (8.8) solo se reproduce con UI:R e impacto en I/A; en FleetSec lo dispara un usuario autenticado sin víctima (PR:L, UI:N) y el impacto demostrado es de confidencialidad: las credenciales robadas (7.7). Lo que permitieran hacer después depende del rol."),
    "V-04": ("XXE",
             "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
             "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
             "La referencia (8.6) asume sin autenticar con impacto en integridad; aquí la importación exige token (PR:L) y solo se demostró lectura de archivos (6.5)."),
    "V-05": ("Mass assignment",
             "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
             "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
             "El registro es público (PR:N en ambos). La referencia (8.1) solo se reproduce con AC:H e impacto total; el rol de administrador da lectura de los datos de todos los usuarios (C:H) y el atacante solo altera su propio privilegio (I:L), sin complejidad añadida (8.2)."),
    "V-06": ("Path traversal",
             "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
             "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
             "La referencia (7.5) asume sin autenticar; la descarga exige token de conductor (PR:L → 6.5)."),
    "V-07": ("Falta de rate limiting",
             "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
             "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
             "Coinciden: el login es público (PR:N); la fuerza bruta lleva a toma de cuenta (C:H)."),
    "V-08": ("Logging de PII",
             "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
             "AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N",
             "La referencia (7.5) asume acceso de red; leer los logs exige acceso local privilegiado (AV:L/PR:H → 4.4). El impacto Ley 1581 se mantiene alto y así se reporta."),
    "V-09": ("IDOR",
             "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
             "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
             "Coinciden: requiere un token de conductor (PR:L) para leer datos de otro titular (C:H)."),
    "V-10": ("Credenciales embebidas",
             "AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
             "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
             "La referencia (9.0) solo se reproduce con AC:H, cambio de ámbito e impacto total; el contexto real es suplantación de admin con la clave del repositorio (9.1)."),
    "X-01": ("Inyección de comandos", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
             "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "Hallazgo adicional: RCE autenticado."),
    "X-02": ("Deserialización insegura", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
             "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "Hallazgo adicional: RCE vía pickle."),
    "X-03": ("Autorización ausente", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
             "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "Hallazgo adicional: un conductor lee la PII de todos."),
    "X-04": ("CORS permisivo", "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
             "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", "Hallazgo adicional: exige que la víctima visite un sitio malicioso (UI:R). Impacto bajo, porque la sesión va en una cabecera que el navegador no envía solo; con sesión en cookies sería alto."),
}

# Puntajes de referencia del enunciado (para la aserción).
REF = {"V-01": 9.8, "V-02": 9.1, "V-03": 8.8, "V-04": 8.6, "V-05": 8.1, "V-06": 7.5,
       "V-07": 7.5, "V-08": 7.5, "V-09": 6.5, "V-10": 9.0}


def main():
    filas = ["| ID | Hallazgo | Vector de referencia | Ref. | Vector contextual | Contextual | Motivo de la diferencia |",
             "|----|----------|----------------------|------|-------------------|------------|-------------------------|"]
    print(f"{'ID':5} {'ref':5} {'ctx':5}")
    for fid, (nombre, ref_v, ctx_v, motivo) in FINDINGS.items():
        ref_s = CVSS3(P + ref_v).scores()[0]
        ctx_s = CVSS3(P + ctx_v).scores()[0]
        ctx_sev = CVSS3(P + ctx_v).severities()[0]
        if fid in REF:
            assert abs(ref_s - REF[fid]) < 1e-9, f"{fid}: {ref_v} da {ref_s}, no {REF[fid]}"
        print(f"{fid:5} {ref_s:<5} {ctx_s:<5} {ctx_sev}")
        filas.append(f"| {fid} | {nombre} | `{ref_v}` | {ref_s} | `{ctx_v}` | {ctx_s} ({ctx_sev}) | {motivo} |")
    out = ("# Puntajes CVSS v3.1 (calculados con la librería `cvss`)\n\n"
           "Generado por `cvss_scores.py`, que **verifica** que el vector de referencia reproduce\n"
           "exactamente el puntaje del enunciado. El vector contextual refleja la explotación real\n"
           "en FleetSec (register/login públicos → PR:N; resto → PR:L).\n\n" + "\n".join(filas) + "\n")
    open("cvss_scores.md", "w").write(out)
    print("\nEscrito cvss_scores.md (aserciones de referencia superadas)")


if __name__ == "__main__":
    main()
