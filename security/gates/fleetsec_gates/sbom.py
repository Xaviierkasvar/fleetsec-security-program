"""Comprueba que el SBOM CycloneDX contiene el sistema y las dependencias directas."""

import sys
from typing import Any

from fleetsec_gates.comun import RAIZ, leer_json, terminar
from fleetsec_gates.trivy import directas_de, normaliza


def evaluar(sbom: dict[str, Any], directas: set[str]) -> tuple[list[str], list[str]]:
    componentes = sbom.get("components") or []
    python = {normaliza(c["name"]) for c in componentes if str(c.get("purl", "")).startswith("pkg:pypi/")}
    bloqueos = [f"falta la dependencia directa {d}" for d in sorted(directas - python)]
    if sbom.get("bomFormat") != "CycloneDX":
        bloqueos.append("no es CycloneDX")
    if not any(c.get("type") == "operating-system" for c in componentes):
        bloqueos.append("falta el sistema operativo")
    return bloqueos, [f"CycloneDX {sbom.get('specVersion')}: {len(componentes)} componentes, {len(python)} de Python"]


if __name__ == "__main__":
    sys.exit(terminar("SBOM", *evaluar(leer_json(sys.argv[1]), directas_de(RAIZ / "app" / "pyproject.toml"))))
