import json
import os
import subprocess

import pytest
import yaml

from fleetsec_gates.comun import RAIZ, Supresiones
from fleetsec_gates.zap import cobertura, evaluar, operaciones, publicar, sin_terminar

NADA = Supresiones({"supresiones": []})
SPEC = {
    "paths": {
        "/health": {"get": {}},
        "/auth/login": {"post": {}},
        "/trips/{trip_id}": {"parameters": [], "get": {"security": [{"b": []}]}},
        "/trips/import": {"post": {"security": [{"b": []}]}},
        "/me": {"get": {"security": [{"b": []}]}},
    }
}


def linea(metodo, ruta, estado, ip="10.0.0.9", logger="fleetsec.access"):
    return json.dumps({"logger": logger, "method": metodo, "path": ruta, "status": estado, "src_ip": ip})


COMPLETO = [
    linea("GET", "/health", 200), linea("POST", "/auth/login", 401), linea("GET", "/trips/3", 404),
    linea("POST", "/trips/import", 400), linea("GET", "/me", 200),
]


def bloquea(lineas):
    return bool(cobertura(operaciones(SPEC), "\n".join(lineas), "10.0.0.9")[0])


def test_operaciones_y_seguridad():
    ops = operaciones(SPEC)
    assert len(ops) == 5
    assert ops[("GET", "/me")] and not ops[("GET", "/health")]
    assert operaciones({"security": [{"b": []}], "paths": {"/a": {"get": {}, "post": {"security": []}}}}) == {
        ("GET", "/a"): True, ("POST", "/a"): False}


def test_umbral_del_80_por_ciento():
    assert not bloquea(COMPLETO)
    assert not bloquea(COMPLETO[:4])
    assert bloquea(COMPLETO[:3])
    assert bloquea([])


def test_no_cuentan_rechazos_ni_otras_ip():
    base = COMPLETO[:3]
    assert bloquea([*base, linea("GET", "/me", 401), linea("POST", "/trips/import", 403)])
    assert bloquea([*base, linea("GET", "/me", 200, ip="127.0.0.1")])
    assert bloquea([*base, linea("GET", "/me", 200, logger="otro")])
    assert bloquea([COMPLETO[0], linea("POST", "/auth/login", 429), COMPLETO[2], COMPLETO[4]])
    assert bloquea([*base, linea("POST", "/me", 405)])


def alerta(riesgo, plugin="40018"):
    return {
        "pluginid": plugin, "alertRef": plugin, "name": "Alerta", "riskcode": riesgo, "riskdesc": "x", "confidence": "2",
        "cweid": "89", "instances": [{"method": "GET", "uri": "http://app:8000/me?q=dato", "evidence": "dato"}],
    }


def test_high_bloquea_y_medium_no(supresion):
    assert evaluar({"site": [{"alerts": [alerta("3")]}]}, NADA)[0]
    assert evaluar({"site": [{"alerts": [alerta("2")]}]}, NADA)[0] == []
    assert evaluar({"site": []}, NADA)[0]
    datos = supresion(herramienta="zap", regla="40018", ambito=["GET /me"])
    assert evaluar({"site": [{"alerts": [alerta("3")]}]}, Supresiones(datos))[0] == []


def test_issue_medium_sin_duplicar(memoria):
    gh, informe = memoria, {"site": [{"alerts": [alerta("2"), alerta("2"), alerta("3", "1"), alerta("1", "2")]}]}
    assert publicar(gh, informe, "https://example.com") == ["40018: creado #1"]
    assert "dato" not in gh.issues[0]["body"]
    assert publicar(gh, informe, "https://example.com") == ["40018: ya abierto #1"]
    gh.issues[0] |= {"state": "closed", "state_reason": "completed"}
    assert publicar(gh, informe, "https://example.com") == ["40018: reabierto #1"]
    gh.issues[0] |= {"state": "closed", "state_reason": "not_planned"}
    assert publicar(gh, informe, "https://example.com") == ["40018: cerrado como no planificado #1"]
    assert len(gh.issues) == 1


@pytest.mark.parametrize(
    ("registro", "bloquea"),
    [
        ("Job activeScan finished, time taken: 00:00:28", False),
        ("Job activeScan finished, time taken: 00:02:54", False),
        ("Job activeScan finished, time taken: 00:02:56", True),
        ("Job activeScan finished, time taken: 00:03:01", True),
        ("Job activeScan finished, time taken: 01:00:00", True),
        ("Job activeScan started", True),
        ("", True),
    ],
)
def test_escaneo_cortado_por_tiempo(registro, bloquea):
    plan = {"jobs": [{"type": "spider"}, {"type": "activeScan", "parameters": {"maxScanDurationInMins": 3}}]}
    assert bool(sin_terminar(registro, plan)) is bloquea


def test_el_plan_no_corta_reglas_en_silencio():
    plan = yaml.safe_load((RAIZ / "security/zap/plan.yaml").read_text())
    escaneo = next(j for j in plan["jobs"] if j["type"] == "activeScan")
    assert escaneo["parameters"]["maxRuleDurationInMins"] == 0
    assert escaneo["parameters"]["maxScanDurationInMins"] > 0


@pytest.mark.parametrize("fichero", ["zap.log", "app-access.log", "zap.json", "zap.html"])
def test_no_publica_informes_con_el_token(tmp_path, fichero):
    origen, destino = tmp_path / "o", tmp_path / "d"
    origen.mkdir()
    destino.mkdir()

    entorno = {**os.environ, "TOKEN": "valor.de-prueba"}

    def publica():
        orden = [str(RAIZ / "security/zap/publicar.sh"), str(origen), str(destino)]
        return subprocess.run(orden, env=entorno, capture_output=True, check=False).returncode

    assert publica() == 1
    (origen / "zap.log").write_text("limpio")
    (origen / fichero).write_text("Authorization: Bearer valor.de-prueba")
    assert publica() == 1
    assert list(destino.iterdir()) == []
    (origen / fichero).write_text("limpio")
    assert publica() == 0
    assert (destino / "zap.log").exists()
