"""Gate de ZAP: alertas High, cobertura medida en el tráfico e Issues de Medium."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from fleetsec_gates.comun import GATES, Supresiones, leer_json, terminar

COBERTURA_MINIMA = 0.80
_METODOS = {"get", "put", "post", "delete", "patch", "head", "options"}
ALTA, MEDIA = "3", "2"


def operaciones(spec: dict[str, Any]) -> dict[tuple[str, str], bool]:
    """(método, plantilla) -> exige autenticación."""
    general = bool(spec.get("security"))
    return {
        (metodo.upper(), ruta): bool(op["security"]) if "security" in op else general
        for ruta, metodos in spec["paths"].items()
        for metodo, op in metodos.items()
        if metodo in _METODOS
    }


def asignar(metodo: str, ruta: str, ops: dict[tuple[str, str], bool]) -> tuple[str, str] | None:
    # Primero las rutas literales: /trips/import no es /trips/{trip_id}.
    for m, plantilla in sorted(ops, key=lambda o: o[1].count("{")):
        patron = "".join("[^/]+" if t.startswith("{") else re.escape(t) for t in re.split(r"(\{[^}]+\})", plantilla))
        if m == metodo and re.fullmatch(patron, ruta):
            return m, plantilla
    return None


def cobertura(ops: dict[tuple[str, str], bool], registro: str, ip: str) -> tuple[list[str], list[str]]:
    """Cuenta las operaciones que la aplicación registró desde la IP de ZAP.

    No basta con que ZAP conozca la URL. Tampoco cuentan las respuestas que no llegan a
    la lógica: 401 o 403 en rutas autenticadas y 429 del limitador.
    """
    estados: dict[tuple[str, str], dict[int, int]] = {}
    for linea in registro.splitlines():
        try:
            e = json.loads(linea[linea.index("{") :])
        except ValueError:
            continue
        if e.get("logger") != "fleetsec.access" or e.get("src_ip") != ip:
            continue
        if op := asignar(e["method"], e["path"], ops):
            cuenta = estados.setdefault(op, {})
            cuenta[e["status"]] = cuenta.get(e["status"], 0) + 1
    utiles = {op for op, c in estados.items() if set(c) - ({401, 403, 429} if ops[op] else {429})}
    notas = [f"{m} {r}: {dict(sorted(estados.get((m, r), {}).items())) or 'sin peticiones'}" for m, r in sorted(ops)]
    if not ops:
        return ["la especificación no tiene operaciones"], notas
    ratio = len(utiles) / len(ops)
    notas.append(f"Cobertura: {len(utiles)}/{len(ops)} = {ratio:.0%} (solicitadas: {len(estados)}/{len(ops)})")
    return ([] if ratio >= COBERTURA_MINIMA else [f"cobertura {ratio:.0%}, mínimo {COBERTURA_MINIMA:.0%}"]), notas


def alertas(informe: dict[str, Any]) -> list[dict[str, Any]]:
    # confidence 0 es un falso positivo marcado en ZAP.
    return [a for s in informe.get("site") or [] for a in s.get("alerts") or [] if a.get("confidence") != "0"]


def afectadas(alerta: dict[str, Any]) -> list[str]:
    """Solo método y ruta: la evidencia o la consulta podrían llevar datos sensibles."""
    return sorted({f"{i['method']} {urlsplit(i['uri']).path or '/'}" for i in alerta.get("instances") or []})


def evaluar(informe: dict[str, Any], supresiones: Supresiones) -> tuple[list[str], list[str]]:
    if not informe.get("site"):
        return ["ZAP no informó ningún sitio: escaneo no válido"], []
    bloqueos, notas = [], []
    for a in alertas(informe):
        texto = f"{a['pluginid']} {a['name']}: {', '.join(afectadas(a)[:5])}"
        if a["riskcode"] != ALTA:
            notas.append(f"{a['riskdesc']}: {texto}")
            continue
        libres = [o for o in afectadas(a) or ["?"] if not supresiones.busca("zap", a["pluginid"], o)]
        (bloqueos if libres else notas).append(f"High: {texto}")
    return bloqueos, notas


def sin_terminar(registro: str, plan: dict[str, Any]) -> list[str]:
    """Un escaneo cortado por tiempo termina con éxito en ZAP: se detecta por su duración."""
    limite = next(j for j in plan["jobs"] if j["type"] == "activeScan")["parameters"]["maxScanDurationInMins"]
    m = re.search(r"Job activeScan finished, time taken: (\d+):(\d+):(\d+)", registro)
    if not m:
        return ["el escaneo activo no terminó"]
    horas, minutos, segundos = map(int, m.groups())
    # ZAP comprueba el límite a intervalos: se deja un margen de cinco segundos.
    if horas * 3600 + minutos * 60 + segundos >= limite * 60 - 5:
        return [f"el escaneo activo agotó su límite de {limite} min: resultado incompleto"]
    return []


def publicar(gh: Any, informe: dict[str, Any], enlace: str) -> list[str]:
    medias: dict[str, dict[str, Any]] = {}
    for a in alertas(informe):
        if a["riskcode"] == MEDIA:
            medias.setdefault(a.get("alertRef") or a["pluginid"], a)
    if medias:
        gh.asegurar_etiqueta("security/medium", "fbca04", "Hallazgo de seguridad de severidad media")
    hechos = []
    for ref, a in sorted(medias.items()):
        cuerpo = "\n".join([
            f"ZAP detectó una alerta de riesgo Medium (regla {ref}, CWE-{a.get('cweid') or '?'}).", "",
            *(f"- `{o}`" for o in afectadas(a)[:20]), "", f"Ejecución: {enlace}",
        ])
        # Por regla y no por URL: las rutas afectadas cambian entre escaneos.
        hechos.append(f"{ref}: {gh.abrir_issue(f'[MEDIUM] ZAP: {a["name"]}', cuerpo, ['security/medium'], f'zap:{ref}')}")
    return hechos


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("accion", choices=["evaluar", "issues"])
    p.add_argument("informe")
    p.add_argument("--spec")
    p.add_argument("--registro")
    p.add_argument("--ip")
    p.add_argument("--registro-zap")
    p.add_argument("--enlace")
    a = p.parse_args()
    informe = leer_json(a.informe)
    if a.accion == "issues":
        from fleetsec_gates.github import GitHub

        return terminar("Issues de ZAP", [], publicar(GitHub(), informe, a.enlace) or ["Sin alertas Medium"])
    bloqueos, notas = evaluar(informe, Supresiones.cargar())
    bajas, detalle = cobertura(operaciones(leer_json(a.spec)), Path(a.registro).read_text(encoding="utf-8"), a.ip)
    plan = yaml.safe_load((GATES / "security/zap/plan.yaml").read_text(encoding="utf-8"))
    cortado = sin_terminar(Path(a.registro_zap).read_text(encoding="utf-8"), plan)
    return terminar("DAST (ZAP)", cortado + bloqueos + bajas, notas + detalle)


if __name__ == "__main__":
    sys.exit(main())
