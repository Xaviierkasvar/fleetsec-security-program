"""Exige etiqueta de versión y digest en toda imagen de Dockerfile y Compose."""

import re
import subprocess
import sys
from pathlib import PurePosixPath

import yaml

from fleetsec_gates.comun import RAIZ, terminar

_REFERENCIA = re.compile(r"^(?P<nombre>[^@\s]+?):(?P<etiqueta>[\w][\w.-]*)@sha256:[0-9a-f]{64}$")
# Ficheros que no deben desaparecer del alcance por un cambio de nombre.
MINIMO_FICHEROS = 3


def revisar(imagen: str) -> str | None:
    if "$" in imagen:
        return "usa una variable: no se puede verificar"
    if "@sha256:" not in imagen:
        return "sin digest"
    m = _REFERENCIA.match(imagen)
    if not m:
        return "sin etiqueta o con digest mal formado"
    if not re.search(r"\d", m["etiqueta"]):
        return f"etiqueta móvil :{m['etiqueta']}"
    return None


def de_dockerfile(texto: str) -> list[str]:
    # La directiva syntax descarga y ejecuta una imagen, aunque parezca un comentario.
    imagenes, etapas = re.findall(r"(?im)^#\s*syntax\s*=\s*(\S+)", texto), set()
    for linea in re.sub(r"\\\s*\n", " ", texto).splitlines():
        partes = linea.split()
        if not partes or partes[0].startswith("#"):
            continue
        orden = partes[0].upper()
        if orden == "FROM":
            resto = [p for p in partes[1:] if not p.startswith("--")]
            if resto[0].lower() not in etapas and resto[0] != "scratch":
                imagenes.append(resto[0])
            if len(resto) == 3 and resto[1].upper() == "AS":
                etapas.add(resto[2].lower())
        elif orden in {"COPY", "ADD", "RUN"}:
            for origen in re.findall(r"--(?:from=|mount=\S*?\bfrom=)([^\s,]+)", linea):
                if origen.lower() not in etapas and not origen.isdigit():
                    imagenes.append(origen)
    return imagenes


def de_compose(texto: str) -> list[str]:
    # Compose añade etiquetas propias, como !override, que SafeLoader rechaza.
    cargador = type("Cargador", (yaml.SafeLoader,), {})
    cargador.add_multi_constructor("!", lambda c, _, nodo: c.construct_object(_sin_etiqueta(nodo), deep=True))
    datos = yaml.load(texto, Loader=cargador) or {}
    servicios = (datos.get("services") or {}).values()
    # Con build, image es solo el nombre local del resultado; su base se revisa en el Dockerfile.
    imagenes = [s["image"] for s in servicios if "image" in s and "build" not in s]
    for s in servicios:
        if isinstance(s.get("build"), dict) and "dockerfile_inline" in s["build"]:
            imagenes += de_dockerfile(s["build"]["dockerfile_inline"])
    return imagenes


def _sin_etiqueta(nodo: yaml.Node) -> yaml.Node:
    tipo = {yaml.SequenceNode: "seq", yaml.MappingNode: "map", yaml.ScalarNode: "str"}[type(nodo)]
    # Nodo nuevo: PyYAML trata como recursivo reconstruir el mismo.
    return type(nodo)(f"tag:yaml.org,2002:{tipo}", nodo.value, nodo.start_mark, nodo.end_mark)


def main() -> int:
    listado = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=RAIZ, capture_output=True, check=True
    ).stdout.decode()
    bloqueos, ficheros, total = [], 0, 0
    for ruta in sorted(set(filter(None, listado.split("\0")))):
        nombre = PurePosixPath(ruta).name.lower()
        if not (RAIZ / ruta).is_file():
            continue
        if "dockerfile" in nombre or nombre == "containerfile":
            extraer = de_dockerfile
        elif nombre.endswith((".yml", ".yaml")) and "compose" in nombre:
            extraer = de_compose
        else:
            continue
        imagenes = extraer((RAIZ / ruta).read_text(encoding="utf-8"))
        ficheros, total = ficheros + 1, total + len(imagenes)
        bloqueos += [f"{ruta}: {i}: {motivo}" for i in imagenes if (motivo := revisar(i))]
    if ficheros < MINIMO_FICHEROS:
        bloqueos.append(f"solo se encontraron {ficheros} ficheros con imágenes")
    return terminar("Imágenes con versión y digest", bloqueos, [f"{total} referencias en {ficheros} ficheros"])


if __name__ == "__main__":
    sys.exit(main())
