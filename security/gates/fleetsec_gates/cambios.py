"""Clasifica los ficheros de un PR para no repetir trabajo que no depende de ellos."""

import argparse
import re
import subprocess
import sys

from fleetsec_gates.comun import RAIZ, salida

SOLICITUD = re.compile(r"^security/break-glass/requests/BG-[0-9]{8}-[0-9]{2}\.yaml$")
AREAS = ("app", "lab", "infra", "detection")
# docker-compose.yml incluye lab/compose.yml, y app/ usa ambos para el DAST.
_PREFIJOS = {
    "app": ("app/", "tests/", "docker-compose.yml", "lab/compose.yml", "scripts/gen-env.sh"),
    "lab": ("lab/",),
    "infra": ("infra/", "ir/threat-intel/"),
    "detection": ("detection/",),
}


def clasificar(cambios: list[tuple[str, str]] | None) -> dict[str, str]:
    """cambios: (estado de git, ruta). None significa análisis completo."""
    # Sin cambios visibles algo falló al comparar: se analiza todo.
    if not cambios:
        return {"completo": "true", "solo_break_glass": "false", **dict.fromkeys(AREAS, "true")}
    rutas = [r for _, r in cambios]
    # Un cambio en el pipeline o en sus reglas puede alterar cualquier gate.
    completo = any(r.startswith((".github/", "security/")) and not SOLICITUD.match(r) for r in rutas)
    return {
        "completo": str(completo).lower(),
        # Solo altas: modificar o borrar una solicitud existente no abre esta vía.
        "solo_break_glass": str(all(e == "A" and SOLICITUD.match(r) for e, r in cambios)).lower(),
        **{a: str(completo or any(r.startswith(_PREFIJOS[a]) for r in rutas)).lower() for a in AREAS},
    }


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--desde", help="commit base; sin él, análisis completo")
    a = p.parse_args()
    cambios = None
    if a.desde:
        crudo = subprocess.run(
            ["git", "diff", "--name-status", "--no-renames", "-z", a.desde, "HEAD", "--"],
            cwd=RAIZ, capture_output=True, check=True,
        ).stdout.decode()
        campos = crudo.split("\0")[:-1]
        cambios = list(zip(campos[::2], campos[1::2], strict=True))
    for nombre, valor in clasificar(cambios).items():
        salida(nombre, valor)
    return 0


if __name__ == "__main__":
    sys.exit(main())
