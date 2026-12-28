"""Break-glass: valida solicitudes, cuenta aprobaciones y calcula exenciones vigentes.

Una solicitud solo surte efecto si está en main, no ha caducado, coincide con el PR y el
commit exactos y su propio PR reunió dos aprobaciones válidas. Esto último se vuelve a
comprobar contra la API en cada uso: fusionar el fichero sin aprobaciones no exime nada.
"""

import argparse
import datetime as dt
import hashlib
import os
import re
import sys
from pathlib import Path
from typing import Any

import yaml

from fleetsec_gates.cambios import SOLICITUD
from fleetsec_gates.comun import propietarios, resumen, salida

CARPETA = "security/break-glass/requests"
# secrets, policy, tests y el propio break-glass no figuran: nunca se eximen.
EXIMIBLES = frozenset({"sast", "sca", "iac", "image", "dast"})
MAX_HORAS = 24
APROBACIONES = 2
PERSONAS = "security/break-glass/personas.yaml"
# Distinto de cualquier nombre de job: GitHub no distingue un job de un estado homónimo.
CONTEXTO = "break-glass/aprobaciones"
_CAMPOS = {"id", "motivo", "solicitante", "gates", "alcance", "solicitado", "caduca", "remediacion"}


class SolicitudInvalida(Exception):
    pass


def _instante(valor: Any, campo: str) -> dt.datetime:
    # YAML entrega datetime sin zona cuando el texto termina en Z.
    if not isinstance(valor, dt.datetime):
        raise SolicitudInvalida(f"{campo} debe ser fecha y hora UTC (AAAA-MM-DDTHH:MM:SSZ)")
    return valor.replace(tzinfo=dt.UTC) if valor.tzinfo is None else valor.astimezone(dt.UTC)


def leer(texto: str, ruta: str) -> dict[str, Any]:
    """Valida la forma. No comprueba la caducidad respecto a ahora."""
    try:
        d = yaml.safe_load(texto)
    except yaml.YAMLError:
        raise SolicitudInvalida("YAML no válido") from None
    if not isinstance(d, dict) or set(d) != _CAMPOS:
        raise SolicitudInvalida(f"los campos deben ser exactamente: {', '.join(sorted(_CAMPOS))}")
    if d["id"] != Path(ruta).stem:
        raise SolicitudInvalida("el id debe coincidir con el nombre del fichero")
    for campo, minimo in (("motivo", 30), ("remediacion", 20)):
        if not isinstance(d[campo], str) or len(d[campo].strip()) < minimo:
            raise SolicitudInvalida(f"{campo} necesita al menos {minimo} caracteres")
    if not isinstance(d["solicitante"], str) or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", d["solicitante"]):
        raise SolicitudInvalida("solicitante debe ser un usuario de GitHub")
    gates = d["gates"]
    if not isinstance(gates, list) or not gates or not all(isinstance(g, str) for g in gates):
        raise SolicitudInvalida("gates debe ser una lista no vacía")
    if ajenos := sorted(set(gates) - EXIMIBLES):
        raise SolicitudInvalida(f"gates no eximibles: {', '.join(ajenos)}")
    alcance = d["alcance"]
    if (
        not isinstance(alcance, dict)
        or set(alcance) != {"pull_request", "commit"}
        or type(alcance["pull_request"]) is not int
        or not re.fullmatch(r"[0-9a-f]{40}", str(alcance["commit"]))
    ):
        raise SolicitudInvalida("alcance necesita pull_request (número) y commit (SHA de 40 caracteres)")
    d["solicitado"], d["caduca"] = _instante(d["solicitado"], "solicitado"), _instante(d["caduca"], "caduca")
    if not dt.timedelta(0) < d["caduca"] - d["solicitado"] <= dt.timedelta(hours=MAX_HORAS):
        raise SolicitudInvalida(f"la vigencia debe ser de {MAX_HORAS} horas como máximo")
    return d


def vigente(solicitud: dict[str, Any], ahora: dt.datetime) -> bool:
    return solicitud["solicitado"] <= ahora < solicitud["caduca"]


def leer_personas(texto: str) -> dict[str, str]:
    """Cuenta de GitHub (en minúsculas) -> persona."""
    datos = yaml.safe_load(texto)
    cuentas = datos.get("cuentas") if isinstance(datos, dict) else None
    if not isinstance(cuentas, dict) or not all(isinstance(p, str) and p for p in cuentas.values()):
        raise ValueError(f"{PERSONAS} debe asignar una persona a cada cuenta")
    return {str(c).lower(): p for c, p in cuentas.items()}


def aprobadores(
    revisiones: list[dict[str, Any]], head: str, duenos: set[str], excluidos: set[str], personas: dict[str, str]
) -> tuple[set[str], list[str]]:
    """Personas que aprueban de forma válida y motivos por los que se descartan las demás.

    Se cuentan personas y no cuentas: quien tiene dos cuentas aprueba una sola vez, y no
    puede aprobar con una lo que solicita o confirma con la otra.
    """
    personas_excluidas = {personas[c] for c in excluidos if c in personas}
    ultima: dict[str, dict[str, Any]] = {}
    # La API las devuelve en orden cronológico. Un comentario no cambia la decisión anterior.
    for r in revisiones:
        if r.get("user") and r["state"] in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}:
            ultima[r["user"]["login"].lower()] = r
    validos: set[str] = set()
    descartes: list[str] = []
    for usuario, r in sorted(ultima.items()):
        if r["state"] == "CHANGES_REQUESTED" and usuario in duenos:
            descartes.append(f"{usuario} pide cambios")
        if r["state"] != "APPROVED":
            continue
        if usuario not in duenos:
            descartes.append(f"{usuario} no figura en CODEOWNERS")
        elif usuario not in personas:
            descartes.append(f"{usuario} no tiene persona asignada")
        elif usuario in excluidos or personas[usuario] in personas_excluidas:
            descartes.append(f"{usuario} es la persona autora o solicitante")
        elif r["commit_id"] != head:
            descartes.append(f"la aprobación de {usuario} es de un commit anterior")
        else:
            validos.add(personas[usuario])
    if any(d.endswith("pide cambios") for d in descartes):
        validos.clear()
    return validos, descartes


def _autorizacion(
    gh: Any, pr: dict[str, Any], solicitante: str, codeowners: str, personas: dict[str, str], ruta: str
) -> tuple[set[str], list[str]]:
    excluidos = {pr["user"]["login"].lower(), solicitante.lower()}
    for c in gh.todos(f"/pulls/{pr['number']}/commits"):
        # Quien aporta un commit tampoco puede aprobarlo. Si GitHub no enlaza su correo con una
        # cuenta, no se sabe quién es: no se puede descartar que sea quien aprueba.
        for k in ("author", "committer"):
            if not (c.get(k) and c[k].get("login")):
                return set(), [f"el commit {str(c.get('sha'))[:7]} no tiene una cuenta de GitHub vinculada"]
            excluidos.add(c[k]["login"].lower())
    return aprobadores(
        gh.todos(f"/pulls/{pr['number']}/reviews"),
        pr["head"]["sha"],
        propietarios(codeowners, ruta),
        excluidos,
        personas,
    )


def evaluar_pr(
    gh: Any, pr: dict[str, Any], codeowners: str, personas: dict[str, str], ahora: dt.datetime
) -> tuple[str, str, dict[str, Any] | None]:
    """Estado (success, failure, pending), descripción y solicitud autorizada."""
    ficheros = gh.todos(f"/pulls/{pr['number']}/files")
    tocados = [
        f for f in ficheros
        if any(str(f.get(k) or "").startswith(CARPETA + "/") for k in ("filename", "previous_filename"))
        and f["filename"] != f"{CARPETA}/.gitkeep"
    ]
    if not tocados:
        return "success", "No aplica: el PR no contiene solicitudes", None
    if len(ficheros) != 1 or tocados[0]["status"] != "added" or not SOLICITUD.match(tocados[0]["filename"]):
        return "failure", "El PR debe añadir un único fichero BG-AAAAMMDD-NN.yaml y nada más", None
    ruta = tocados[0]["filename"]
    try:
        # El fichero del PR se lee como dato; el código que lo valida es el de main.
        texto = gh.contenido(ruta, pr["head"]["sha"])
        solicitud = leer(texto, ruta)
    except SolicitudInvalida as error:
        return "failure", str(error), None
    if solicitud["solicitante"].lower() != pr["user"]["login"].lower():
        return "failure", "El solicitante debe ser el autor del PR", None
    if not vigente(solicitud, ahora):
        return "failure", "La solicitud está caducada o aún no empieza", None
    validos, descartes = _autorizacion(gh, pr, solicitud["solicitante"], codeowners, personas, ruta)
    if len(validos) < APROBACIONES:
        detalle = f" ({'; '.join(descartes)})" if descartes else ""
        return "pending", f"{len(validos)} de {APROBACIONES} personas aprueban{detalle}", None
    solicitud |= {"aprobadores": sorted(validos), "ruta": ruta, "huella": hashlib.sha256(texto.encode()).hexdigest()}
    return "success", f"Autorizado por {', '.join(sorted(validos))}", solicitud


def _de_main(base: Path) -> tuple[str, dict[str, str]]:
    return (
        (base / ".github" / "CODEOWNERS").read_text(encoding="utf-8"),
        leer_personas((base / PERSONAS).read_text(encoding="utf-8")),
    )


def exenciones(
    gh: Any, base: Path, rama: str, numero: int, commit: str, ahora: dt.datetime
) -> tuple[set[str], list[str]]:
    """Gates eximidos para un PR y commit, según las solicitudes ya fusionadas."""
    gates: set[str] = set()
    notas: list[str] = []
    codeowners, personas = _de_main(base)
    for fichero in sorted((base / CARPETA).glob("BG-*.yaml")):
        ruta = f"{CARPETA}/{fichero.name}"
        texto = fichero.read_text(encoding="utf-8")
        try:
            s = leer(texto, ruta)
        except SolicitudInvalida as error:
            notas.append(f"{fichero.stem}: ignorada, {error}")
            continue
        if s["alcance"] != {"pull_request": numero, "commit": commit}:
            continue
        if not vigente(s, ahora):
            notas.append(f"{fichero.stem}: caducada el {s['caduca']:%Y-%m-%d %H:%M} UTC; los gates vuelven a bloquear")
            continue
        commits = gh.todos(f"/commits?path={ruta}&sha={rama}")
        origen = {p["number"]: p for c in commits for p in gh.get(f"/commits/{c['sha']}/pulls") if p.get("merged_at")}
        if len(commits) != 1 or len(origen) != 1:
            notas.append(f"{fichero.stem}: ignorada, no procede de un único PR fusionado")
            continue
        pr = next(iter(origen.values()))
        if gh.contenido(ruta, pr["head"]["sha"]) != texto:
            notas.append(f"{fichero.stem}: ignorada, el contenido difiere del aprobado")
            continue
        validos, descartes = _autorizacion(gh, pr, s["solicitante"], codeowners, personas, ruta)
        if len(validos) < APROBACIONES:
            notas.append(f"{fichero.stem}: ignorada, {len(validos)} personas aprueban {descartes}")
            continue
        gates |= set(s["gates"])
        notas.append(f"{fichero.stem}: exime {', '.join(sorted(s['gates']))} hasta {s['caduca']:%Y-%m-%d %H:%M} UTC")
    return gates, notas


def caducada(base: Path, pr: dict[str, Any], ahora: dt.datetime) -> str | None:
    """Id de una solicitud ya vencida para este PR y commit.

    Un check verde no caduca solo: sin esto, un PR eximido podría fusionarse después del plazo.
    """
    for fichero in sorted((base / CARPETA).glob("BG-*.yaml")):
        try:
            s = leer(fichero.read_text(encoding="utf-8"), fichero.name)
        except SolicitudInvalida:
            continue
        if s["alcance"] == {"pull_request": pr["number"], "commit": pr["head"]["sha"]} and s["caduca"] <= ahora:
            return s["id"]
    return None


def cuerpo_issue(s: dict[str, Any], pr: int, enlace: str) -> str:
    cita = "\n".join(f"> {linea}" for linea in s["motivo"].strip().splitlines())
    remedio = "\n".join(f"> {linea}" for linea in s["remediacion"].strip().splitlines())
    return f"""Se autorizó una excepción temporal a los gates de seguridad.

| Campo | Valor |
|---|---|
| Solicitud | `{s["ruta"]}` (PR #{pr}) |
| Solicitante | `{s["solicitante"]}` |
| Aprobadores | {", ".join(f"`{a}`" for a in s["aprobadores"])} |
| Gates eximidos | {", ".join(f"`{g}`" for g in sorted(s["gates"]))} |
| Alcance | PR #{s["alcance"]["pull_request"]}, commit `{s["alcance"]["commit"]}` |
| Vigencia (UTC) | {s["solicitado"]:%Y-%m-%d %H:%M} a {s["caduca"]:%Y-%m-%d %H:%M} |
| SHA-256 de la solicitud | `{s["huella"]}` |
| Ejecución | {enlace} |

**Motivo**

{cita}

**Remediación comprometida**

{remedio}

**Seguimiento**

- [ ] Corregir la causa y comprobar que los gates eximidos vuelven a pasar sin excepción
- [ ] Revisar lo desplegado durante la vigencia
- [ ] Documentar la revisión posterior y cerrar este Issue"""


def _evaluar(gh: Any, head: str | None) -> int:
    """Con head, evalúa los PR de ese commit; sin él, solo bloquea los que tienen una exención vencida."""
    ahora = dt.datetime.now(dt.UTC)
    base = Path(os.environ["BASE"])
    codeowners, personas = _de_main(base)
    enlace = os.environ["ENLACE"]
    # Se parte de los PR abiertos: el evento de un fork no trae el número de PR.
    for pr in gh.todos("/pulls?state=open&base=main"):
        sha, solicitud = pr["head"]["sha"], None
        if vencida := caducada(base, pr, ahora):
            estado, detalle = "failure", f"La exención {vencida} caducó: corrige y sube un commit nuevo"
        elif sha == head:
            estado, detalle, solicitud = evaluar_pr(gh, pr, codeowners, personas, ahora)
        else:
            continue
        if solicitud:
            # Primero el registro de auditoría: si falla, no se autoriza.
            gh.asegurar_etiqueta("security/critical", "b60205", "Hallazgo o excepción de severidad crítica")
            gh.asegurar_etiqueta("break-glass", "d93f0b", "Excepción temporal a los gates")
            abierto = gh.abrir_issue(
                f"[CRITICAL] Break-glass {solicitud['id']}",
                cuerpo_issue(solicitud, pr["number"], enlace),
                ["break-glass", "security/critical"],
                f"break-glass:{solicitud['id']}:{solicitud['huella']}",
            )
            print(f"Issue {abierto}")
        gh.pedir("POST", f"/statuses/{sha}", {
            "state": estado, "context": CONTEXTO, "description": detalle[:140], "target_url": enlace,
        })
        resumen(f"PR #{pr['number']}: {estado}", [detalle])
    return 0


def main() -> int:
    from fleetsec_gates.github import GitHub

    p = argparse.ArgumentParser()
    p.add_argument("accion", choices=["evaluar", "caducar", "exenciones"])
    p.add_argument("--head", default="")
    p.add_argument("--pr", type=int)
    a = p.parse_args()
    if a.accion == "caducar":
        return _evaluar(GitHub(), None)
    if not re.fullmatch(r"[0-9a-f]{40}", a.head):
        sys.exit("head no es un SHA")
    if a.accion == "evaluar":
        return _evaluar(GitHub(), a.head)
    gates, notas = exenciones(GitHub(), Path(os.environ["BASE"]), "main", a.pr, a.head, dt.datetime.now(dt.UTC))
    resumen("Break-glass", notas or ["Sin solicitudes para este PR y commit"])
    salida("gates", ",".join(sorted(gates & EXIMIBLES)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
