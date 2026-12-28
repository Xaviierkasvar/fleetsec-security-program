"""Gates sobre el JSON de Trivy: dependencias por CVSS e imagen por severidad."""

import argparse
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

from fleetsec_gates.comun import RAIZ, Supresiones, leer_json, terminar

UMBRAL_DIRECTA = 8.0
UMBRAL_INDIRECTA = 9.0
# Sin CVSS v3: severidades cuyo rango alcanza el umbral. UNKNOWN bloquea.
SIN_CVSS_DIRECTA = {"HIGH", "CRITICAL", "UNKNOWN"}
SIN_CVSS_INDIRECTA = {"CRITICAL", "UNKNOWN"}


def cvss3(vuln: dict[str, Any]) -> float | None:
    """La puntuación v3 más alta entre las fuentes (NVD, GHSA, distribución)."""
    notas = [f["V3Score"] for f in (vuln.get("CVSS") or {}).values() if f.get("V3Score")]
    return max(notas) if notas else None


def normaliza(nombre: str) -> str:
    return re.sub(r"[-_.]+", "-", nombre).lower()


def evaluar_sca(
    informe: dict[str, Any], supresiones: Supresiones, directas_por_fichero: dict[str, set[str]]
) -> tuple[list[str], list[str]]:
    bloqueos, notas = [], []
    # Dos resultados pueden compartir Target: se recorren todos, sin indexar por él.
    resultados = informe.get("Results") or []
    for fichero, declaradas in directas_por_fichero.items():
        paquetes = [p for r in resultados if r["Target"] == fichero for p in r.get("Packages") or []]
        directas = {normaliza(p["Name"]) for p in paquetes if p.get("Relationship") == "direct"}
        if faltan := sorted(declaradas - directas):
            bloqueos.append(f"{fichero}: Trivy no informa como directas {', '.join(faltan)}")
    for r in resultados:
        destino = r["Target"]
        relacion = {(p["Name"], p.get("Version")): p.get("Relationship") for p in r.get("Packages") or []}
        for v in r.get("Vulnerabilities") or []:
            # Sin relación conocida (requirements.txt) se aplica el umbral estricto.
            indirecta = relacion.get((v["PkgName"], v.get("InstalledVersion"))) == "indirect"
            nota, nivel = cvss3(v), str(v.get("Severity") or "UNKNOWN").upper()
            if nota is not None:
                bloquea = nota >= (UMBRAL_INDIRECTA if indirecta else UMBRAL_DIRECTA)
            else:
                bloquea = nivel in (SIN_CVSS_INDIRECTA if indirecta else SIN_CVSS_DIRECTA)
            texto = (
                f"{v['VulnerabilityID']} {v['PkgName']} {v.get('InstalledVersion')} "
                f"({'indirecta' if indirecta else 'directa'}, CVSSv3 {nota if nota is not None else 'ausente'}, {nivel}) "
                f"en {destino}; corregida en {v.get('FixedVersion') or 'sin versión'}"
            )
            if not bloquea:
                notas.append(texto)
            elif sup := supresiones.busca("trivy", v["VulnerabilityID"], v["PkgName"]):
                notas.append(f"suprimida por {sup}: {texto}")
            else:
                bloqueos.append(texto)
        notas.append(f"{destino}: {len(r.get('Packages') or [])} paquetes")
    return bloqueos, notas


def evaluar_imagen(informe: dict[str, Any], supresiones: Supresiones) -> tuple[list[str], list[str]]:
    bloqueos, notas, conteo, corregibles, sin_clasificar = [], [], {}, set(), set()
    resultados = informe.get("Results") or []
    if not any(r.get("Class") == "os-pkgs" for r in resultados):
        bloqueos.append("Trivy no reconoció los paquetes del sistema: imagen sin analizar")
    for r in resultados:
        for v in r.get("Vulnerabilities") or []:
            nivel = str(v.get("Severity") or "UNKNOWN").upper()
            conteo[nivel] = conteo.get(nivel, 0) + 1
            if nivel == "HIGH" and v.get("FixedVersion"):
                corregibles.add(f"{v['PkgName']} {v['FixedVersion']}")
            if nivel == "UNKNOWN":
                sin_clasificar.add(v["PkgName"])
            if nivel != "CRITICAL":
                continue
            texto = f"{v['VulnerabilityID']} {v['PkgName']} {v.get('InstalledVersion')} ({v.get('Status', '?')})"
            if sup := supresiones.busca("trivy", v["VulnerabilityID"], v["PkgName"]):
                notas.append(f"suprimida por {sup}: {texto}")
            else:
                bloqueos.append(texto)
    notas.append(f"Vulnerabilidades por severidad: {conteo or 'ninguna'}")
    notas.append(f"HIGH con corrección disponible: {', '.join(sorted(corregibles)) or 'ninguna'}")
    if sin_clasificar:
        notas.append(f"AVISO: sin severidad asignada, revisar a mano: {', '.join(sorted(sin_clasificar))}")
    return bloqueos, notas


def directas_de(pyproject: Path) -> set[str]:
    declaradas = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["dependencies"]
    return {normaliza(re.split(r"[\s\[<>=!~;@]", d, maxsplit=1)[0]) for d in declaradas}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("modo", choices=["sca", "imagen"])
    p.add_argument("informe")
    a = p.parse_args()
    informe, supresiones = leer_json(a.informe), Supresiones.cargar()
    if a.modo == "imagen":
        return terminar("Imagen (Trivy)", *evaluar_imagen(informe, supresiones))
    directas = {f"{d}/uv.lock": directas_de(RAIZ / d / "pyproject.toml") for d in ("app", "security/gates")}
    return terminar("SCA (Trivy + CVSS)", *evaluar_sca(informe, supresiones, directas))


if __name__ == "__main__":
    sys.exit(main())
