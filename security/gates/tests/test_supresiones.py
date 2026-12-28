import datetime as dt

import pytest

from fleetsec_gates.comun import RAIZ, Supresiones, hoy, propietarios
from fleetsec_gates.supresiones import configuracion, marcas_en_linea, sin_entrada, validar_fichero


def errores(datos):
    return validar_fichero(datos, {"duena"}, hoy())


def test_entrada_valida(supresion):
    assert errores(supresion()) == []


@pytest.mark.parametrize("campo", ["razon", "fecha", "responsable", "vencimiento", "ambito", "regla"])
def test_falta_un_campo(supresion, campo):
    assert f"falta {campo}" in errores(supresion(**{campo: None}))[0]


@pytest.mark.parametrize(
    ("cambios", "mensaje"),
    [
        ({"vence_en": -1}, "vencida"),
        ({"vence_en": 200}, "entre 1 y 180"),
        ({"razon": "falso"}, "demasiado breve"),
        ({"responsable": "otra"}, "no figura en CODEOWNERS"),
        ({"ambito": ["app/*"]}, "sin comodines"),
        ({"regla": "*"}, "identificador exacto"),
        ({"fecha": hoy() + dt.timedelta(days=5)}, "fecha futura"),
        ({"vencimiento": "pronto"}, "AAAA-MM-DD"),
        ({"extra": 1}, "campos desconocidos"),
    ],
)
def test_entrada_invalida(supresion, cambios, mensaje):
    assert any(mensaje in e for e in errores(supresion(**cambios)))


def test_vence_hoy_sigue_vigente_y_ayer_no(supresion):
    assert Supresiones(supresion(vence_en=0)).busca("semgrep", "regla-x", "app/a.py") == "SUP-001"
    assert Supresiones(supresion(vence_en=-1)).busca("semgrep", "regla-x", "app/a.py") is None
    assert Supresiones(supresion()).busca("semgrep", "regla-x", "app/b.py") is None


@pytest.mark.parametrize(
    ("ruta", "texto", "mensaje"),
    [
        ("app/a.py", "x = 1  # nosemgrep", "suprime todo"),
        ("infra/a.tf", "#checkov:skip=CKV_AWS_1", "sin motivo"),
        ("infra/a.tf", "#checkov:skip=CKV_AWS_1:", "sin motivo"),
        ("app/a.py", "x = 1  # gitleaks:allow", "no se admite"),
    ],
)
def test_marcas_prohibidas(ruta, texto, mensaje):
    assert mensaje in marcas_en_linea(ruta, texto)[1][0]


@pytest.mark.parametrize(
    ("ruta", "texto", "esperado"),
    [
        ("app/a.py", "x  # nosemgrep: a.b.regla-x, regla-y", {("semgrep", "regla-x"), ("semgrep", "regla-y")}),
        ("infra/a.tf", "#checkov:skip=CKV_AWS_1:motivo suficiente", {("checkov", "CKV_AWS_1")}),
        ("infra/a.tf", "#trivy:ignore:AVD-AWS-0001", {("trivy", "AVD-AWS-0001")}),
        (".github/workflows/a.yml", "on: # zizmor: ignore[dangerous-triggers]", {("zizmor", "dangerous-triggers")}),
    ],
)
def test_marcas_exigen_entrada(ruta, texto, esperado, supresion):
    halladas, fallos = marcas_en_linea(ruta, texto)
    assert fallos == []
    assert {(h, r) for h, r, _ in halladas} == esperado
    assert len(sin_entrada(halladas, {"supresiones": []})[0]) == len(esperado)


def test_marca_con_entrada_y_entrada_muerta(supresion):
    datos = supresion(herramienta="checkov", regla="CKV_AWS_1", ambito=["infra/a.tf"])
    assert sin_entrada({("checkov", "CKV_AWS_1", "infra/a.tf")}, datos) == ([], [])
    # Sin uso solo avisa: la supresión se fusiona antes que el código que la necesita.
    bloqueos, avisos = sin_entrada(set(), datos)
    assert bloqueos == [] and "no corresponde" in avisos[0]


def test_huella_de_gitleaks():
    halladas, _ = marcas_en_linea("lab/.gitleaksignore", "# nota\nlab/a.py:aws-access-token:16\n")
    assert halladas == {("gitleaks", "aws-access-token", "lab/a.py")}


def test_codeowners_gana_la_ultima_y_no_cuenta_equipos():
    texto = "* @General\n/security/ @Ana @org/equipo # nota\n/security/a.yaml @Beto\n"
    assert propietarios(texto, "app/x.py") == {"general"}
    assert propietarios(texto, "security/b.yaml") == {"ana"}
    assert propietarios(texto, "security/a.yaml") == {"beto"}


@pytest.mark.parametrize(
    "ruta",
    [
        "trivy.yaml", "trivy.yml", ".trivy.yaml", "trivy-secret.yaml", "app/trivy.yaml", ".trivyignore", ".trivyignore.yaml",
        ".semgrepignore", "app/.semgrepignore", ".semgrep.yml", ".gitleaksignore", "app/.gitleaks.toml", ".checkov.yaml",
        "infra/envs/demo/.checkov.yml", ".github/zizmor.yml", ".github/actionlint.yaml", ".shellcheckrc",
    ],
)
def test_configuracion_que_relaja_un_gate(ruta):
    assert "no se admite" in configuracion(ruta, "severity: [LOW]")[0]


def test_configuracion_del_repositorio_es_valida():
    for ruta in (".gitleaks.toml", "infra/.checkov.yaml", "security/tools/trivy-config.yaml", "lab/.gitleaksignore"):
        if (RAIZ / ruta).is_file():
            assert configuracion(ruta, (RAIZ / ruta).read_text()) == []
    assert configuracion("app/pyproject.toml", "") == []
    for ruta in ("reports/cache/trivy/db/trivy.db", ".main", ".main/x"):
        assert "no se admite" in configuracion(ruta, "")[0]


@pytest.mark.parametrize(
    ("busca", "pone"),
    [
        ("  - checkov/fixtures", "  - checkov/fixtures\n  - envs/demo"),
        ("compact: true", "compact: true\nskip-check: [CKV_AWS_1]"),
        ("compact: true", "compact: true\nsoft-fail: true"),
        ("checkov/policies", "otra/carpeta"),
    ],
)
def test_checkov_no_amplia_sus_exclusiones(busca, pone):
    texto = (RAIZ / "infra/.checkov.yaml").read_text()
    assert busca in texto
    assert "difiere" in configuracion("infra/.checkov.yaml", texto.replace(busca, pone))[0]


@pytest.mark.parametrize(
    "texto",
    [
        "[extend]\nuseDefault = false",
        "title = 'x'",
        "[extend]\nuseDefault = true\ndisabledRules = ['aws-access-token']",
        "[extend]\nuseDefault = true\n[allowlist]\npaths = ['app']",
        "[extend]\nuseDefault = true\n[[allowlists]]\npaths = ['app']",
        "[extend]\nuseDefault = true\n[[rules]]\nid = 'x'\n[[rules.allowlists]]\npaths = ['app']",
    ],
)
def test_gitleaks_no_reduce_sus_reglas(texto):
    assert configuracion(".gitleaks.toml", texto)
