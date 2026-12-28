import base64
import datetime as dt

import pytest
import yaml

from fleetsec_gates import breakglass as bg
from fleetsec_gates.comun import RAIZ, propietarios

HEAD, VIEJO, CORRECCION = "a" * 40, "b" * 40, "c" * 40
AHORA = dt.datetime(2026, 12, 27, 12, 0, tzinfo=dt.UTC)
RUTA = f"{bg.CARPETA}/BG-20261227-01.yaml"
OWNERS = "* @autora\n/security/break-glass/requests/ @autora @autora2 @beto @beto2 @carla @sin-persona\n"
PERSONAS = {"autora": "p1", "autora2": "p1", "beto": "p2", "beto2": "p2", "carla": "p3"}


def solicitud(**cambios):
    campos = {
        "id": "BG-20261227-01", "motivo": "Caída de producción; la corrección espera a un parche externo",
        "solicitante": "autora", "gates": "[sca]", "alcance": f"{{pull_request: 7, commit: {CORRECCION}}}",
        "solicitado": "2026-12-27T10:00:00Z", "caduca": "2026-12-27T20:00:00Z",
        "remediacion": "Actualizar la dependencia en 48 horas", **cambios,
    }
    return "".join(f"{k}: {v}\n" for k, v in campos.items())


def revision(usuario, commit=HEAD, estado="APPROVED"):
    return {"user": {"login": usuario}, "state": estado, "commit_id": commit}


class Falso:
    """Respuestas de la API para un PR con una solicitud."""

    def __init__(self, revisiones, texto=None, ficheros=None, autores=("autora",), commits=1, fusionado=True):
        self.revisiones, self.texto = revisiones, texto or solicitud()
        self.ficheros = ficheros or [{"filename": RUTA, "status": "added"}]
        self.autores, self.commits, self.fusionado = autores, commits, fusionado

    def todos(self, ruta):
        if ruta.startswith("/commits?path="):
            return [{"sha": str(n)} for n in range(self.commits)]
        return {
            "files": self.ficheros,
            "commits": [{"sha": HEAD, "author": a and {"login": a}, "committer": {"login": "web-flow"}} for a in self.autores],
            "reviews": self.revisiones,
        }[ruta.rsplit("/", 1)[1]]

    def get(self, ruta):
        return [{**PR, "merged_at": "2026-12-27T11:00:00Z" if self.fusionado else None}]

    def contenido(self, ruta, ref):
        return base64.b64decode(base64.b64encode(self.texto.encode())).decode()


PR = {"number": 5, "user": {"login": "autora"}, "head": {"sha": HEAD}}


def estado(*revisiones, ahora=AHORA, **kw):
    return bg.evaluar_pr(Falso(list(revisiones), **kw), PR, OWNERS, PERSONAS, ahora)


def test_dos_aprobaciones_validas_autorizan():
    resultado, _, s = estado(revision("beto"), revision("carla"))
    assert resultado == "success"
    assert s["aprobadores"] == ["p2", "p3"]


@pytest.mark.parametrize(
    ("revisiones", "detalle"),
    [
        ([], "0 de 2"),
        ([revision("beto")], "1 de 2"),
        ([revision("beto"), revision("Beto")], "1 de 2"),
        ([revision("beto"), revision("autora")], "autora es la persona autora"),
        ([revision("beto"), revision("carla", VIEJO)], "commit anterior"),
        ([revision("beto"), revision("beto2")], "1 de 2"),
        ([revision("beto"), revision("autora2")], "autora2 es la persona autora"),
        ([revision("beto"), revision("sin-persona")], "no tiene persona asignada"),
        ([revision("beto"), revision("ajeno")], "no figura en CODEOWNERS"),
        ([revision("beto"), revision("carla"), revision("carla", estado="DISMISSED")], "1 de 2"),
        ([revision("beto"), revision("carla"), revision("carla", estado="CHANGES_REQUESTED")], "carla pide cambios"),
    ],
)
def test_aprobaciones_insuficientes(revisiones, detalle):
    resultado, texto, s = estado(*revisiones)
    assert (resultado, s) == ("pending", None)
    assert detalle in texto


def test_un_comentario_posterior_no_retira_la_aprobacion():
    assert estado(revision("beto"), revision("carla"), revision("carla", estado="COMMENTED"))[0] == "success"


def test_las_dos_cuentas_actuales_no_autorizan_nada():
    personas = bg.leer_personas((RAIZ / bg.PERSONAS).read_text())
    duenos = propietarios((RAIZ / ".github/CODEOWNERS").read_text(), RUTA)
    assert duenos == set(personas) == {"xaviierkasvar", "fcasti10"}
    revisiones = [revision("Xaviierkasvar"), revision("fcasti10")]
    assert len(bg.aprobadores(revisiones, HEAD, duenos, set(), personas)[0]) == 1
    assert bg.aprobadores(revisiones, HEAD, duenos, {"xaviierkasvar"}, personas)[0] == set()


def test_commit_sin_cuenta_vinculada_no_es_concluyente():
    resultado, detalle, _ = estado(revision("beto"), revision("carla"), autores=("autora", None))
    assert resultado == "pending"
    assert "no tiene una cuenta" in detalle


@pytest.mark.parametrize("texto", ["", "cuentas: [a]", "cuentas: {a: }", "cuentas: {a: 1}"])
def test_mapa_de_personas_invalido(texto):
    with pytest.raises(ValueError):
        bg.leer_personas(texto)


def test_quien_aporta_commits_no_aprueba():
    assert estado(revision("beto"), revision("carla"), autores=("autora", "carla"))[0] == "pending"


@pytest.mark.parametrize(
    "cambios",
    [
        {"gates": "[secrets]"},
        {"gates": "[sca, policy]"},
        {"gates": "[]"},
        {"motivo": "urgente"},
        {"caduca": "2026-12-28T10:00:01Z"},
        {"caduca": "2026-12-27T09:00:00Z"},
        {"caduca": "mañana"},
        {"alcance": "{pull_request: 7, commit: main}"},
        {"alcance": "{pull_request: 7}"},
        {"id": "BG-20261227-02"},
        {"solicitante": "beto"},
        {"otro": "1"},
    ],
)
def test_solicitud_invalida_se_rechaza_aun_con_dos_aprobaciones(cambios):
    assert estado(revision("beto"), revision("carla"), texto=solicitud(**cambios))[0] == "failure"


def test_solicitud_caducada_se_rechaza():
    tarde = AHORA + dt.timedelta(hours=8)
    assert estado(revision("beto"), revision("carla"), ahora=tarde)[0] == "failure"


@pytest.mark.parametrize(
    "ficheros",
    [
        [{"filename": RUTA, "status": "modified"}],
        [{"filename": RUTA, "status": "removed"}],
        [{"filename": RUTA, "status": "added"}, {"filename": "app/a.py", "status": "modified"}],
        [{"filename": f"{bg.CARPETA}/otra.yaml", "status": "added"}],
        [{"filename": "docs/x.yaml", "previous_filename": RUTA, "status": "renamed"}],
    ],
)
def test_la_solicitud_va_sola_y_no_se_modifica(ficheros):
    assert estado(revision("beto"), revision("carla"), ficheros=ficheros)[0] == "failure"


def test_pr_sin_solicitudes_no_aplica():
    assert estado(ficheros=[{"filename": "app/a.py", "status": "modified"}])[0] == "success"


@pytest.fixture
def base(tmp_path):
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github/CODEOWNERS").write_text(OWNERS)
    (tmp_path / bg.CARPETA).mkdir(parents=True)
    (tmp_path / RUTA).write_text(solicitud())
    (tmp_path / bg.PERSONAS).write_text(yaml.safe_dump({"cuentas": PERSONAS}))
    return tmp_path


def exentos(base, revisiones=("beto", "carla"), numero=7, commit=CORRECCION, ahora=AHORA, **kw):
    return bg.exenciones(Falso([revision(r) for r in revisiones], **kw), base, "main", numero, commit, ahora)[0]


def test_exencion_vigente(base):
    assert exentos(base) == {"sca"}


@pytest.mark.parametrize(
    "caso",
    [
        {"ahora": dt.datetime(2026, 12, 27, 20, 0, tzinfo=dt.UTC)},
        {"numero": 8},
        {"commit": HEAD},
        {"revisiones": ("beto",)},
        {"revisiones": ("beto", "autora")},
        {"revisiones": ("beto", "beto2")},
        {"autores": ("autora", None)},
        {"commits": 2},
        {"fusionado": False},
        {"texto": solicitud(gates="[dast]")},
    ],
    ids=["caducada", "otro PR", "otro commit", "una aprobación", "aprueba el autor", "misma persona", "commit sin cuenta", "modificada", "sin fusionar", "difiere"],
)
def test_sin_exencion(base, caso):
    assert exentos(base, **caso) == set()


def test_el_issue_cita_el_motivo_sin_interpretarlo():
    _, _, s = estado(revision("beto"), revision("carla"))
    cuerpo = bg.cuerpo_issue(s, 5, "https://example.com")
    assert "> Caída de producción" in cuerpo
    assert "`p2`, `p3`" in cuerpo


class Escritura(Falso):
    def __init__(self, prs, *revisiones, **kw):
        super().__init__(list(revisiones), **kw)
        self.prs, self.estados, self.orden = prs, [], []

    def todos(self, ruta):
        return self.prs if ruta.startswith("/pulls?") else super().todos(ruta)

    def asegurar_etiqueta(self, *_):
        pass

    def abrir_issue(self, titulo, cuerpo, etiquetas, huella):
        self.orden.append(titulo)
        return "creado #1"

    def pedir(self, metodo, ruta, cuerpo):
        self.orden.append("estado")
        self.estados.append((ruta, cuerpo["state"]))


@pytest.fixture
def entorno(base, monkeypatch):
    monkeypatch.setenv("BASE", str(base))
    monkeypatch.setenv("ENLACE", "https://example.com")
    return base


def vigencia(desde, hasta):
    ahora = dt.datetime.now(dt.UTC)
    return {
        c: (ahora + dt.timedelta(hours=h)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for c, h in (("solicitado", desde), ("caduca", hasta))
    }


def test_al_autorizar_registra_el_issue_antes_que_el_estado(entorno):
    gh = Escritura([PR], revision("beto"), revision("carla"), texto=solicitud(**vigencia(-1, 5)))
    bg._evaluar(gh, HEAD)
    assert gh.orden == ["[CRITICAL] Break-glass BG-20261227-01", "estado"]
    assert gh.estados == [(f"/statuses/{HEAD}", "success")]


def test_sin_autorizar_no_abre_issue(entorno):
    gh = Escritura([PR], revision("beto"), texto=solicitud(**vigencia(-1, 5)))
    bg._evaluar(gh, HEAD)
    assert gh.orden == ["estado"]
    assert gh.estados[0][1] == "pending"


@pytest.mark.parametrize("head", [None, CORRECCION])
def test_exencion_vencida_vuelve_a_bloquear_el_pr(entorno, head):
    corregido = {**PR, "number": 7, "head": {"sha": CORRECCION}}
    (entorno / RUTA).write_text(solicitud(**vigencia(-10, -1)))
    gh = Escritura([corregido, PR], ficheros=[{"filename": "app/a.py", "status": "modified"}])
    bg._evaluar(gh, head)
    assert gh.estados == [(f"/statuses/{CORRECCION}", "failure")]
    # Un commit nuevo ya no coincide con la solicitud: decide security-gate.
    gh = Escritura([{**corregido, "head": {"sha": VIEJO}}])
    bg._evaluar(gh, None)
    assert gh.estados == []


def test_exencion_vigente_no_bloquea_el_pr(entorno):
    (entorno / RUTA).write_text(solicitud(**vigencia(-1, 5)))
    gh = Escritura([{**PR, "number": 7, "head": {"sha": CORRECCION}}])
    bg._evaluar(gh, None)
    assert gh.estados == []
