import pytest

from fleetsec_gates import sast
from fleetsec_gates.comun import Supresiones
from fleetsec_gates.sast import evaluar_lab, publicar, sin_analizar

NADA = Supresiones({"supresiones": []})


def evaluar(informe, supresiones, objetivos=("app/a.py",)):
    return sast.evaluar(informe, supresiones, list(objetivos))


def hallazgo(severidad="ERROR", regla="regla-x", linea=1, **meta):
    return {
        "check_id": f"security.semgrep.rules.{regla}", "path": "app/a.py",
        "start": {"line": linea}, "end": {"line": linea}, "extra": {"severity": severidad, "metadata": meta},
    }


def informe(*hallazgos, errores=()):
    return {"results": list(hallazgos), "errors": list(errores), "paths": {"scanned": ["app/a.py"]}}


@pytest.mark.parametrize(
    ("severidad", "bloquea"),
    [("ERROR", True), ("CRITICAL", True), ("HIGH", True), ("WARNING", False), ("INFO", False), ("NUEVA", True)],
)
def test_equivalencia(severidad, bloquea):
    assert bool(evaluar(informe(hallazgo(severidad)), NADA)[0]) is bloquea


def test_warning_con_impacto_y_probabilidad_altos_bloquea():
    assert evaluar(informe(hallazgo("WARNING", impact="HIGH", likelihood="HIGH")), NADA)[0]
    assert evaluar(informe(hallazgo("WARNING", impact="HIGH", likelihood="LOW")), NADA)[0] == []


def test_ignora_reglas_que_no_son_de_seguridad():
    assert evaluar(informe(hallazgo(category="maintainability")), NADA)[0] == []
    assert evaluar(informe(hallazgo(category="security")), NADA)[0]


def test_error_de_analisis_bloquea():
    assert evaluar(informe(errores=[{"type": "Timeout", "path": "app/a.py"}]), NADA)[0]


def test_supresion(supresion):
    assert evaluar(informe(hallazgo()), Supresiones(supresion()))[0] == []
    assert evaluar(informe(hallazgo()), Supresiones(supresion(vence_en=-1)))[0]


def test_lab_falla_si_deja_de_detectar(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app/a.py").write_text("otra()\npeligro()\n")
    esperado = {
        "detectables": [{"id": "V-01", "fichero": "app/a.py", "contiene": "peligro()", "reglas": ["regla-x"]}],
        "no_detectables": [{"id": "V-09", "cubierta_por": "tests"}],
    }
    assert evaluar_lab(informe(hallazgo(linea=2)), esperado, tmp_path)[0] == []
    # La misma regla en otra línea no cuenta como detección.
    assert evaluar_lab(informe(hallazgo(linea=1)), esperado, tmp_path)[0] == ["V-01 regla-x: DEJÓ DE DETECTARSE"]
    assert evaluar_lab(informe(), esperado, tmp_path)[0]


@pytest.mark.parametrize(
    "omitido", ["app/vendor/x.py", "app/tests/x.py", "app/grande.py", "app/Dockerfile", "app/otro.Dockerfile"]
)
def test_un_fichero_sin_analizar_bloquea(omitido):
    assert evaluar(informe(), NADA, ["app/a.py", omitido])[0] == [f"sin analizar: {omitido}"]


def test_cero_ficheros_bloquea_y_los_datos_no_exigen_reglas():
    assert evaluar(informe(), NADA, [])[0] == ["no hay ficheros que analizar"]
    assert sin_analizar(informe(), ["app/a.py", "app/uv.lock", "app/documents/x.txt"]) == []


def test_medium_abre_un_issue_por_regla_y_fichero(memoria, supresion):
    medios = informe(
        hallazgo("WARNING", linea=3), hallazgo("WARNING", linea=9), hallazgo("ERROR", "grave"), hallazgo("INFO", "leve"),
        hallazgo("WARNING", "estilo", category="maintainability"),
    )
    assert publicar(memoria, medios, NADA, "https://example.com") == ["regla-x app/a.py: creado #1"]
    assert "app/a.py:3" in memoria.issues[0]["body"] and "app/a.py:9" in memoria.issues[0]["body"]
    # Mover el código no crea otro.
    movido = informe(hallazgo("WARNING", linea=40))
    assert publicar(memoria, movido, NADA, "https://example.com") == ["regla-x app/a.py: ya abierto #1"]
    assert publicar(memoria, medios, Supresiones(supresion()), "https://example.com") == []
