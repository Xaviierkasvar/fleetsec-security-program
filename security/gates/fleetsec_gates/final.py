"""Decide el check obligatorio `security-gate` a partir del resultado de cada job."""

import json
import os
import sys
from typing import Any

from fleetsec_gates.breakglass import EXIMIBLES
from fleetsec_gates.comun import terminar

# Área cuyo cambio obliga a ejecutar el job. Los que no figuran aquí se ejecutan siempre.
AREA = {
    "sast-lab": "lab",
    "tests": "app",
    "detection": "detection",
    "iac": "infra",
    "build": "app",
    "image": "app",
    "dast": "app",
}
SIN_CODIGO = {"sast", "sca", *AREA}
SOLO_MAIN = "issues"
# Lista propia: quitar un job de `needs` en el workflow no lo saca del gate.
JOBS = frozenset({"changes", "exenciones", "secrets", "policy", "gates-tests", SOLO_MAIN, *SIN_CODIGO})


def motivo_de_omision(job: str, evento: str, rama_principal: bool, cambios: dict[str, str]) -> str | None:
    if job == SOLO_MAIN and not (rama_principal and evento != "pull_request"):
        return "solo abre Issues en main"
    if evento != "pull_request":
        return None
    if job in SIN_CODIGO and cambios.get("solo_break_glass") == "true":
        return "el PR solo añade una solicitud de break-glass"
    if job in AREA and cambios.get(AREA[job]) == "false":
        return f"el PR no toca {AREA[job]}"
    return None


def evaluar(
    needs: dict[str, Any], evento: str, rama_principal: bool, esperados: frozenset[str] = JOBS
) -> tuple[list[str], list[str]]:
    bloqueos = [f"{j}: no figura en needs" for j in sorted(esperados - set(needs))]
    notas: list[str] = []
    cambios = (needs.get("changes") or {}).get("outputs") or {}
    texto = ((needs.get("exenciones") or {}).get("outputs") or {}).get("gates") or ""
    # La intersección impide que una salida alterada exima otro gate, como el de secretos.
    eximidos = {g for g in texto.split(",") if g} & EXIMIBLES
    for job, datos in sorted(needs.items()):
        resultado = datos["result"]
        if resultado == "success":
            notas.append(f"{job}: correcto")
        elif resultado == "skipped" and (motivo := motivo_de_omision(job, evento, rama_principal, cambios)):
            notas.append(f"{job}: omitido, {motivo}")
        elif resultado == "failure" and job in eximidos:
            notas.append(f"ATENCIÓN {job}: FALLA, eximido por break-glass vigente")
        else:
            bloqueos.append(f"{job}: {resultado}")
    return bloqueos, notas


def main() -> int:
    needs = json.loads(os.environ["NEEDS"])
    rama_principal = os.environ["REF"] == "refs/heads/main"
    return terminar("security-gate", *evaluar(needs, os.environ["EVENTO"], rama_principal))


if __name__ == "__main__":
    sys.exit(main())
