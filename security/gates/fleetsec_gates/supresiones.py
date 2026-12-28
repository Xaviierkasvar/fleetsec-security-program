"""Valida security/suppressions.yaml y que ninguna excepción viva fuera de él."""

import datetime as dt
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import yaml

from fleetsec_gates.breakglass import CARPETA, PERSONAS, leer_personas
from fleetsec_gates.comun import RAIZ, hoy, propietarios, terminar

HERRAMIENTAS = {"semgrep", "trivy", "checkov", "zap", "gitleaks", "zizmor"}
CAMPOS = {"id", "herramienta", "regla", "ambito", "razon", "fecha", "responsable", "vencimiento"}
MAX_DIAS = 180
MIN_RAZON = 20

# (herramienta, expresión). El grupo 1 es la regla; el 2, el motivo en línea.
_MARCAS = (
    ("semgrep", re.compile(r"(?:^|[\s#/*])nosem(?:grep)?\b(?:\s*:\s*([\w.,\- ]+))?")),
    ("checkov", re.compile(r"\b(?:checkov|bridgecrew):skip=([\w]+)(?::(.*))?")),
    ("trivy", re.compile(r"\b(?:trivy|tfsec):ignore:([\w\-]+)")),
    ("zizmor", re.compile(r"\bzizmor:\s*ignore\[([\w\-, ]+)\]")),
)
_PERMITIDO_GITLEAKS = re.compile(r"\bgitleaks:allow\b")
# Los .md describen las marcas y security/gates las busca y las prueba: no son supresiones.
_EXCLUIDOS = re.compile(r"(\.md$|^security/gates/)")
# Ficheros que las herramientas cargan solas y con los que un PR podría relajar un gate.
_CONFIG_PROHIBIDA = re.compile(
    r"^(\.?trivy.*\.ya?ml|\.trivyignore.*|\.semgrepignore|\.semgrep(\.ya?ml)?|\.semgrepconfig.*|\.?gitleaks\.toml|"
    r"\.gitleaksignore|\.?checkov\.ya?ml|\.?zizmor\.ya?ml|actionlint\.ya?ml|\.?shellcheckrc)$",
    re.IGNORECASE,
)
_CONFIG_ADMITIDA = {
    ".gitleaks.toml", "lab/.gitleaksignore", "infra/.checkov.yaml", "security/tools/trivy-config.yaml",
}
_CHECKOV = {
    "framework": ["terraform"],
    "external-checks-dir": ["checkov/policies"],
    "skip-path": ["checkov/fixtures", r"\.terraform/"],
    "download-external-modules": False,
    "compact": True,
}


def validar_fichero(datos: Any, duenos: set[str], fecha: dt.date) -> list[str]:
    if not isinstance(datos, dict) or not isinstance(datos.get("supresiones"), list):
        return ["suppressions.yaml debe tener una lista 'supresiones'"]
    errores: list[str] = []
    ids: set[str] = set()
    for n, e in enumerate(datos["supresiones"], 1):
        if not isinstance(e, dict):
            errores.append(f"entrada {n}: no es un mapa")
            continue
        quien = f"{e.get('id') or f'entrada {n}'}"
        if faltan := sorted(CAMPOS - {k for k, v in e.items() if v not in (None, "", [])}):
            errores.append(f"{quien}: falta {', '.join(faltan)}")
            continue
        if sobran := sorted(set(e) - CAMPOS):
            errores.append(f"{quien}: campos desconocidos {', '.join(sobran)}")
        if not re.fullmatch(r"SUP-\d{3}", str(e["id"])) or e["id"] in ids:
            errores.append(f"{quien}: id repetido o distinto de SUP-NNN")
        ids.add(e["id"])
        if e["herramienta"] not in HERRAMIENTAS:
            errores.append(f"{quien}: herramienta desconocida")
        ambito = e["ambito"]
        if not isinstance(ambito, list) or any(not isinstance(a, str) or "*" in a for a in ambito):
            errores.append(f"{quien}: ambito debe ser una lista de valores exactos, sin comodines")
        if not isinstance(e["regla"], str) or "*" in e["regla"]:
            errores.append(f"{quien}: regla debe ser un identificador exacto")
        if len(str(e["razon"]).strip()) < MIN_RAZON:
            errores.append(f"{quien}: razon demasiado breve (mínimo {MIN_RAZON} caracteres)")
        if str(e["responsable"]).lower() not in duenos:
            errores.append(f"{quien}: el responsable no figura en CODEOWNERS")
        inicio, fin = e["fecha"], e["vencimiento"]
        if type(inicio) is not dt.date or type(fin) is not dt.date:
            errores.append(f"{quien}: fecha y vencimiento deben ser AAAA-MM-DD")
            continue
        # Un día de margen: el autor puede estar en un huso por delante de UTC.
        if inicio > fecha + dt.timedelta(days=1):
            errores.append(f"{quien}: fecha futura")
        if fin < fecha:
            errores.append(f"{quien}: vencida el {fin}")
        if not inicio < fin <= inicio + dt.timedelta(days=MAX_DIAS):
            errores.append(f"{quien}: el vencimiento debe quedar entre 1 y {MAX_DIAS} días después de la fecha")
    return errores


def marcas_en_linea(ruta: str, texto: str) -> tuple[set[tuple[str, str, str]], list[str]]:
    """Devuelve (herramienta, regla, ruta) de cada excepción y los errores de forma."""
    halladas: set[tuple[str, str, str]] = set()
    errores: list[str] = []
    nombre = Path(ruta).name
    if nombre == ".gitleaksignore":
        for linea in texto.splitlines():
            if (linea := linea.strip()) and not linea.startswith("#"):
                partes = linea.rsplit(":", 2)
                if len(partes) != 3:
                    errores.append(f"{ruta}: huella no válida")
                else:
                    halladas.add(("gitleaks", partes[1], partes[0].split(":")[-1]))
        return halladas, errores
    for n, linea in enumerate(texto.splitlines(), 1):
        if _PERMITIDO_GITLEAKS.search(linea):
            errores.append(f"{ruta}:{n}: gitleaks:allow no se admite; usa la huella exacta en .gitleaksignore")
        for herramienta, patron in _MARCAS:
            if not (m := patron.search(linea)):
                continue
            if not m.group(1):
                errores.append(f"{ruta}:{n}: {herramienta} sin identificador de regla suprime todo")
                continue
            if herramienta == "checkov" and len((m.group(2) or "").strip()) < 10:
                errores.append(f"{ruta}:{n}: checkov:skip={m.group(1)} sin motivo")
            reglas = m.group(1).split(",") if herramienta in {"semgrep", "zizmor"} else [m.group(1)]
            for regla in reglas:
                halladas.add((herramienta, regla.strip().split(".")[-1], ruta))
    return halladas, errores


def configuracion(ruta: str, texto: str) -> list[str]:
    """La configuración de las herramientas no puede reducir lo que analizan."""
    if ruta.startswith(("reports/", ".main")):
        return [f"{ruta}: no se admite; el pipeline usa esa ruta para sus propios ficheros"]
    if ruta == "infra/.checkov.yaml":
        datos = yaml.safe_load(texto)
        if datos == _CHECKOV:
            return []
        return [f"{ruta}: difiere de la configuración aprobada; amplía _CHECKOV en fleetsec_gates/supresiones.py"]
    if ruta == ".gitleaks.toml":
        datos = tomllib.loads(texto)
        extend = datos.get("extend") or {}
        reglas = [datos, *datos.get("rules", [])]
        if extend.get("useDefault") is not True or extend.get("disabledRules") or extend.get("path"):
            return [f"{ruta}: debe extender las reglas por defecto sin desactivar ninguna"]
        if any(k in r for r in reglas for k in ("allowlist", "allowlists")):
            return [f"{ruta}: no admite allowlists; usa la huella exacta en lab/.gitleaksignore"]
        return []
    if ruta not in _CONFIG_ADMITIDA and _CONFIG_PROHIBIDA.match(Path(ruta).name):
        return [f"{ruta}: no se admite; podría relajar un gate sin pasar por suppressions.yaml"]
    if ruta == "security/tools/trivy-config.yaml" and yaml.safe_load(texto) != {}:
        return [f"{ruta}: debe estar vacío"]
    return []


def sin_entrada(halladas: set[tuple[str, str, str]], datos: Any) -> tuple[list[str], list[str]]:
    """Excepciones sin registrar, que bloquean, y entradas sin uso, que solo se avisan.

    Las segundas no bloquean porque una supresión se fusiona antes que el código que la usa.
    """
    registradas = {(e["herramienta"], e["regla"], a) for e in datos["supresiones"] for a in e["ambito"]}
    bloqueos = [f"{ruta}: {h} {regla} sin entrada en suppressions.yaml" for h, regla, ruta in sorted(halladas - registradas)]
    # Checkov, Gitleaks y zizmor solo se suprimen junto al código.
    avisos = [
        f"AVISO {ruta}: la entrada de {h} {regla} no corresponde a ninguna excepción; elimínala si no la va a usar otro PR"
        for h, regla, ruta in sorted(registradas - halladas)
        if h in {"checkov", "gitleaks", "zizmor"}
    ]
    return bloqueos, avisos


def main() -> int:
    # Aquí se valida el fichero del propio PR; los gates, en cambio, aplican el de main.
    datos = yaml.safe_load((RAIZ / "security" / "suppressions.yaml").read_text(encoding="utf-8"))
    codeowners = (RAIZ / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    errores = validar_fichero(datos, propietarios(codeowners, "security/suppressions.yaml"), hoy())
    personas = leer_personas((RAIZ / PERSONAS).read_text(encoding="utf-8"))
    sin_persona = propietarios(codeowners, f"{CARPETA}/x") - set(personas)
    errores += [f"{PERSONAS}: falta la cuenta {c}, que figura en CODEOWNERS" for c in sorted(sin_persona)]
    listado = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=RAIZ, capture_output=True, check=True
    ).stdout.decode()
    halladas: set[tuple[str, str, str]] = set()
    for ruta in sorted(set(filter(None, listado.split("\0")))):
        fichero = RAIZ / ruta
        # El pipeline retira .main y reports/ antes de analizar: basta con que figuren en Git.
        errores += configuracion(ruta, fichero.read_text(encoding="utf-8", errors="replace") if fichero.is_file() else "")
        if _EXCLUIDOS.search(ruta) or fichero.is_symlink() or not fichero.is_file():
            continue
        nuevas, fallos = marcas_en_linea(ruta, fichero.read_text(encoding="utf-8", errors="replace"))
        halladas |= nuevas
        errores += fallos
    avisos: list[str] = []
    if not errores:
        errores, avisos = sin_entrada(halladas, datos)
    resumen = f"{len(datos['supresiones'])} entradas, {len(halladas)} excepciones en el código"
    return terminar("Supresiones", errores, [*avisos, resumen])


if __name__ == "__main__":
    sys.exit(main())
