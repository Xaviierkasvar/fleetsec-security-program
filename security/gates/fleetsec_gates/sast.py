"""Gate de Semgrep para app/ y verificación de las fallas conocidas de lab/."""

import argparse
import sys
from pathlib import Path
from typing import Any

import yaml

from fleetsec_gates.comun import GATES, RAIZ, Supresiones, leer_json, terminar

# Las reglas antiguas usan ERROR/WARNING/INFO; las nuevas, la escala CRITICAL..LOW.
EQUIVALENCIA = {
    "CRITICAL": "CRITICAL",
    "ERROR": "HIGH",
    "HIGH": "HIGH",
    "WARNING": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "INFO": "LOW",
    "LOW": "LOW",
}


def severidad(resultado: dict[str, Any]) -> str:
    meta = resultado["extra"].get("metadata") or {}
    base = EQUIVALENCIA.get(str(resultado["extra"].get("severity")).upper(), "CRITICAL")
    # Impacto y probabilidad altos a la vez se tratan como HIGH aunque la regla diga WARNING.
    if base in {"MEDIUM", "LOW"} and meta.get("impact") == "HIGH" and meta.get("likelihood") == "HIGH":
        return "HIGH"
    return base


def regla(resultado: dict[str, Any]) -> str:
    return resultado["check_id"].rsplit(".", 1)[-1]


def errores_de_analisis(informe: dict[str, Any]) -> list[str]:
    """Un fichero que Semgrep no pudo analizar no está limpio: está sin revisar."""
    return [f"análisis incompleto: {e.get('type')} en {e.get('path', '?')}" for e in informe.get("errors", [])]


def analizable(ruta: str) -> bool:
    nombre = ruta.rsplit("/", 1)[-1].lower()
    return nombre.endswith((".py", ".pyi")) or "dockerfile" in nombre


def sin_analizar(informe: dict[str, Any], objetivos: list[str]) -> list[str]:
    """Contrasta lo que Semgrep dice haber analizado con la lista de Git."""
    if not objetivos:
        return ["no hay ficheros que analizar"]
    faltan = {o for o in objetivos if analizable(o)} - set(informe["paths"]["scanned"])
    return [f"sin analizar: {f}" for f in sorted(faltan)]


def de_seguridad(informe: dict[str, Any]) -> list[dict[str, Any]]:
    """Las reglas de estilo o mantenibilidad del ruleset público no son hallazgos de seguridad."""
    return [
        r for r in informe["results"] if (r["extra"].get("metadata") or {}).get("category", "security") == "security"
    ]


def evaluar(informe: dict[str, Any], supresiones: Supresiones, objetivos: list[str]) -> tuple[list[str], list[str]]:
    bloqueos, notas = errores_de_analisis(informe) + sin_analizar(informe, objetivos), []
    for r in de_seguridad(informe):
        nivel = severidad(r)
        texto = f"{nivel} {regla(r)} {r['path']}:{r['start']['line']}"
        if nivel not in {"CRITICAL", "HIGH"}:
            notas.append(texto)
        elif sup := supresiones.busca("semgrep", regla(r), r["path"]):
            notas.append(f"suprimido por {sup}: {texto}")
        else:
            bloqueos.append(texto)
    notas.append(f"{len(informe['paths']['scanned'])} ficheros analizados de {len(objetivos)} en Git")
    return bloqueos, notas


def publicar(gh: Any, informe: dict[str, Any], supresiones: Supresiones, enlace: str) -> list[str]:
    """Un Issue por regla y fichero: la línea cambia con cada edición y no identifica el hallazgo."""
    grupos: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for r in de_seguridad(informe):
        if severidad(r) == "MEDIUM" and not supresiones.busca("semgrep", regla(r), r["path"]):
            grupos.setdefault((regla(r), r["path"]), []).append(r)
    if grupos:
        gh.asegurar_etiqueta("security/medium", "fbca04", "Hallazgo de seguridad de severidad media")
    hechos = []
    for (nombre, ruta), hallazgos in sorted(grupos.items()):
        cwe = (hallazgos[0]["extra"].get("metadata") or {}).get("cwe") or "sin CWE"
        lineas = sorted({r["start"]["line"] for r in hallazgos})
        cuerpo = "\n".join([
            f"Semgrep detectó un hallazgo MEDIUM (regla `{nombre}`; {'; '.join(cwe) if isinstance(cwe, list) else cwe}).",
            "", *(f"- `{ruta}:{n}`" for n in lineas), "", f"Ejecución: {enlace}",
        ])
        titulo = f"[MEDIUM] Semgrep: {nombre} en {ruta}"
        hecho = gh.abrir_issue(titulo, cuerpo, ["security/medium"], f"semgrep:{nombre}:{ruta}")
        hechos.append(f"{nombre} {ruta}: {hecho}")
    return hechos


def evaluar_lab(informe: dict[str, Any], esperado: dict[str, Any], raiz: Path = RAIZ) -> tuple[list[str], list[str]]:
    bloqueos, notas = errores_de_analisis(informe), []
    for falla in esperado["detectables"]:
        lineas = (raiz / falla["fichero"]).read_text(encoding="utf-8").splitlines()
        for nombre in falla["reglas"]:
            detectada = any(
                regla(r) == nombre
                and r["path"] == falla["fichero"]
                and falla["contiene"] in "\n".join(lineas[r["start"]["line"] - 1 : r["end"]["line"]])
                for r in informe["results"]
            )
            (notas if detectada else bloqueos).append(
                f"{falla['id']} {nombre}: {'detectada' if detectada else 'DEJÓ DE DETECTARSE'}"
            )
    notas += [f"{f['id']}: no la ve SAST ({f['cubierta_por']})" for f in esperado["no_detectables"]]
    return bloqueos, notas


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("modo", choices=["app", "lab", "issues"])
    p.add_argument("informe")
    p.add_argument("--objetivos")
    p.add_argument("--enlace")
    a = p.parse_args()
    informe = leer_json(a.informe)
    if a.modo == "issues":
        from fleetsec_gates.github import GitHub

        hechos = publicar(GitHub(), informe, Supresiones.cargar(), a.enlace)
        return terminar("Issues de Semgrep", [], hechos or ["Sin hallazgos MEDIUM"])
    objetivos = [o for o in Path(a.objetivos).read_bytes().decode().split("\0") if o]
    if a.modo == "app":
        return terminar("SAST app/", *evaluar(informe, Supresiones.cargar(), objetivos))
    esperado = yaml.safe_load((GATES / "security/semgrep/lab-expected.yaml").read_text(encoding="utf-8"))
    bloqueos, notas = evaluar_lab(informe, esperado)
    return terminar("SAST lab/ (las reglas siguen detectando)", sin_analizar(informe, objetivos) + bloqueos, notas)


if __name__ == "__main__":
    sys.exit(main())
