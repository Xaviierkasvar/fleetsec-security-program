"""Gate de Checkov: sin fallos, con la política propia ejecutada y omisiones registradas."""

import re
import sys
from pathlib import Path
from typing import Any

from fleetsec_gates.comun import RAIZ, Supresiones, leer_json, terminar

POLITICA = "CKV_FLEETSEC_1"


def supresion_de(omision: dict[str, Any], supresiones: Supresiones, raiz: Path) -> str | None:
    """Busca la supresión por el archivo donde está escrito el motivo.

    Checkov atribuye la omisión de una llamada a un módulo al archivo del módulo, no al
    que contiene el comentario, así que file_path no sirve para localizarla.
    """
    regla, motivo = omision["check_id"], str(omision["check_result"].get("suppress_comment") or "").strip()
    for s in supresiones.vigentes:
        if s.herramienta != "checkov" or s.regla != regla:
            continue
        for ruta in s.ambito:
            texto = (raiz / ruta).read_text(encoding="utf-8") if (raiz / ruta).is_file() else ""
            if motivo in {m.strip() for m in re.findall(rf"checkov:skip={regla}:(.*)", texto)}:
                return s.id
    return None


def evaluar(informe: Any, supresiones: Supresiones, raiz: Path = RAIZ) -> tuple[list[str], list[str]]:
    if not isinstance(informe, dict) or "results" not in informe:
        return ["Checkov no encontró Terraform que analizar"], []
    r = informe["results"]
    bloqueos = [f"{c['check_id']} {c['resource']}: {c['check_name']}" for c in r["failed_checks"]]
    bloqueos += [f"fichero sin analizar: {f}" for f in r.get("parsing_errors") or []]
    ejecutada = [c for c in r["passed_checks"] + r["failed_checks"] if c["check_id"] == POLITICA]
    if not ejecutada:
        bloqueos.append(f"{POLITICA} no se ejecutó: la política de 22 y 3389 no está cargada")
    if any(c["check_id"] == POLITICA for c in r["skipped_checks"]):
        bloqueos.append(f"{POLITICA} no admite omisiones")
    for c in r["skipped_checks"]:
        if not supresion_de(c, supresiones, raiz):
            bloqueos.append(f"{c['check_id']} omitida en {c['resource']} sin supresión vigente")
    return sorted(set(bloqueos)), [
        f"{len(r['passed_checks'])} aprobadas, {len(r['skipped_checks'])} omitidas, {POLITICA} en {len(ejecutada)} recursos"
    ]


if __name__ == "__main__":
    sys.exit(terminar("IaC (Checkov)", *evaluar(leer_json(sys.argv[1]), Supresiones.cargar())))
