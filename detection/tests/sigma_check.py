"""Ejecuta `sigma check` validando las etiquetas contra ATT&CK v14.1.

pySigma descarga por defecto la última versión de ATT&CK, donde T1562.008 y la táctica
defense-evasion ya no existen con ese identificador. El proyecto usa v14, así que se fija esa
versión con un extracto local (IDs, nombres y tácticas). Eso evita además la descarga en CI.

`python sigma_check.py --refresh` regenera el extracto desde el repositorio de MITRE.
"""
import json
import sys
import tempfile
import urllib.request
from pathlib import Path

from sigma.cli.main import main
from sigma.data import mitre_attack

URL = ("https://raw.githubusercontent.com/mitre/cti/ATT%26CK-v14.1/"
       "enterprise-attack/enterprise-attack.json")
EXTRACT = Path(__file__).parent / "attack-v14.1-extract.json"
FIELDS = ("type", "name", "x_mitre_shortname", "kill_chain_phases")


def refresh() -> None:
    with urllib.request.urlopen(URL, timeout=120) as response:
        source = json.load(response)["objects"]
    objects = [
        {k: o[k] for k in FIELDS if k in o} | {"external_references": [
            {"source_name": r["source_name"], "external_id": r["external_id"]}
            for r in o["external_references"] if r["source_name"] == "mitre-attack"]}
        for o in source
        if o["type"] in ("x-mitre-tactic", "attack-pattern")
        and not o.get("revoked") and not o.get("x_mitre_deprecated")
    ]
    lines = ",\n".join(json.dumps(o, separators=(",", ":")) for o in objects)
    EXTRACT.write_text(f'{{"source":"{URL}","objects":[\n{lines}\n]}}\n')
    print(f"{len(objects)} objetos")


if sys.argv[1:] == ["--refresh"]:
    refresh()
else:
    with tempfile.TemporaryDirectory() as cache:
        mitre_attack.set_cache_dir(cache)
        mitre_attack.set_url(str(EXTRACT))
        sys.argv = ["sigma", "check", "--fail-on-error", "--fail-on-issues", *sys.argv[1:]]
        main()
