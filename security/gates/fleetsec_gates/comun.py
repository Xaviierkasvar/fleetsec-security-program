"""Utilidades compartidas: supresiones, CODEOWNERS y salida."""

import datetime as dt
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

# De dónde salen los gates y las supresiones, y qué se analiza. En un PR, lo primero es main.
GATES = Path(os.environ.get("FLEETSEC_GATES") or Path(__file__).resolve().parents[3])
RAIZ = Path(os.environ.get("FLEETSEC_RAIZ") or GATES)
SUPRESIONES = GATES / "security" / "suppressions.yaml"


def hoy() -> dt.date:
    return dt.datetime.now(dt.UTC).date()


def leer_json(ruta: str | Path) -> Any:
    """Un informe ausente o ilegible debe bloquear, nunca pasar por vacío."""
    try:
        return json.loads(Path(ruta).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        sys.exit(f"BLOQUEA: informe ilegible {ruta}: {type(error).__name__}")


@dataclass(frozen=True)
class Supresion:
    id: str
    herramienta: str
    regla: str
    ambito: tuple[str, ...]
    vencimiento: dt.date


class Supresiones:
    """Solo entrega las vigentes; una vencida deja de aplicar aunque nadie la borre."""

    def __init__(self, datos: Any, fecha: dt.date | None = None) -> None:
        fecha = fecha or hoy()
        self.vigentes: list[Supresion] = []
        for e in (datos or {}).get("supresiones") or []:
            s = Supresion(e["id"], e["herramienta"], e["regla"], tuple(e["ambito"]), e["vencimiento"])
            if s.vencimiento >= fecha:
                self.vigentes.append(s)

    @classmethod
    def cargar(cls, ruta: Path = SUPRESIONES) -> "Supresiones":
        return cls(yaml.safe_load(ruta.read_text(encoding="utf-8")))

    def busca(self, herramienta: str, regla: str, ambito: str) -> str | None:
        for s in self.vigentes:
            if s.herramienta == herramienta and s.regla == regla and ambito in s.ambito:
                return s.id
        return None


def propietarios(texto: str, ruta: str) -> set[str]:
    """Usuarios de CODEOWNERS para una ruta. Gana la última coincidencia, como en GitHub.

    Solo admite patrones anclados (`*`, `/fichero`, `/carpeta/`). Los equipos se ignoran:
    no se pueden contar como personas, así que restan aprobadores en vez de sumarlos.
    """
    resultado: set[str] = set()
    for linea in texto.splitlines():
        partes = linea.split("#", 1)[0].split()
        if not partes:
            continue
        patron, duenos = partes[0], partes[1:]
        if patron == "*" or ruta == patron.lstrip("/") or (patron.endswith("/") and ruta.startswith(patron.strip("/") + "/")):
            resultado = {d[1:].lower() for d in duenos if re.fullmatch(r"@[A-Za-z0-9-]+", d)}
    return resultado


def resumen(titulo: str, lineas: list[str]) -> None:
    print("\n".join([titulo, *lineas]))
    if destino := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(destino, "a", encoding="utf-8") as f:
            f.write("\n".join([f"### {titulo}", "", *(f"- {x}" for x in lineas), ""]) + "\n")


def terminar(gate: str, bloqueos: list[str], notas: list[str]) -> int:
    estado = "BLOQUEA" if bloqueos else "PASA"
    resumen(f"{gate}: {estado}", [*(f"BLOQUEA {b}" for b in bloqueos), *notas])
    return 1 if bloqueos else 0


def salida(nombre: str, valor: str) -> None:
    if "\n" in valor or "\r" in valor:
        raise ValueError("valor multilínea en GITHUB_OUTPUT")
    print(f"{nombre}={valor}")
    if destino := os.environ.get("GITHUB_OUTPUT"):
        with open(destino, "a", encoding="utf-8") as f:
            f.write(f"{nombre}={valor}\n")
