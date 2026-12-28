"""V-10: claves solo por entorno. Incluye el endurecimiento HTTP general."""

import os
import secrets
import subprocess
import sys

import pytest
from conftest import ANA, RAIZ
from fleetsec.config import Settings
from pydantic import ValidationError

OBLIGATORIAS = ("DATABASE_URL", "REDIS_URL", "JWT_SIGNING_KEY", "JWT_ISSUER", "JWT_AUDIENCE", "DOCUMENTS_DIR")


def _arrancar(variables: dict[str, str]):
    return subprocess.run(
        [sys.executable, "-m", "fleetsec"],
        env={"PATH": os.environ["PATH"], "PYTHONPATH": str(RAIZ / "app"), **variables},
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )


def _variables(entorno) -> dict[str, str]:
    return {k.upper(): str(v) for k, v in entorno.items()}


@pytest.mark.parametrize("nombre", OBLIGATORIAS)
def test_arranque_falla_sin_variable(entorno, nombre):
    variables = _variables(entorno)
    del variables[nombre]
    proceso = _arrancar(variables)
    assert proceso.returncode == 1
    assert nombre in proceso.stderr
    assert "Traceback" not in proceso.stderr


def test_arranque_falla_con_clave_debil_sin_imprimirla(entorno):
    debil = "clave-corta-" + secrets.token_hex(4)
    proceso = _arrancar({**_variables(entorno), "JWT_SIGNING_KEY": debil})
    assert proceso.returncode == 1
    assert "JWT_SIGNING_KEY" in proceso.stderr
    assert debil not in proceso.stderr + proceso.stdout


def test_la_configuracion_no_expone_secretos(entorno, claves):
    texto = repr(Settings(**entorno))
    assert claves["jwt"] not in texto and claves["admin"] not in texto


def test_sin_valores_por_defecto_para_la_clave(entorno, monkeypatch):
    monkeypatch.delenv("JWT_SIGNING_KEY", raising=False)
    incompleto = {k: v for k, v in entorno.items() if k != "jwt_signing_key"}
    with pytest.raises(ValidationError):
        Settings(**incompleto)


def test_rotacion_invalida_tokens_anteriores(app, client, auth, monkeypatch, entorno):
    assert client.get("/me", headers=auth()).status_code == 200
    nueva = Settings(**{**entorno, "jwt_signing_key": secrets.token_hex(32)})
    monkeypatch.setitem(app.state._state, "settings", nueva)
    assert client.get("/me", headers=auth()).status_code == 401


def test_cabeceras_de_seguridad(client):
    cabeceras = client.get("/health").headers
    assert cabeceras["x-content-type-options"] == "nosniff"
    assert cabeceras["x-frame-options"] == "DENY"
    assert cabeceras["cache-control"] == "no-store"
    assert "default-src 'none'" in cabeceras["content-security-policy"]
    assert "max-age=" in cabeceras["strict-transport-security"]
    assert "x-request-id" in cabeceras


def test_cors_cerrado(client):
    origen = {"Origin": "https://atacante.example", "Access-Control-Request-Method": "GET"}
    for respuesta in (client.options("/me", headers=origen), client.get("/health", headers=origen)):
        assert not [c for c in respuesta.headers if c.startswith("access-control-")]


def test_limite_de_cuerpo(client, auth):
    grande = b"x" * 70000
    xml = {**auth(), "Content-Type": "application/xml"}
    assert client.post("/trips/import", content=grande, headers=xml).status_code == 413
    # Por fragmentos, sin Content-Length.
    assert client.post("/trips/import", content=iter([grande[:40000], grande[:40000]]), headers=xml).status_code == 413


def test_docs_interactivos_desactivados(client):
    assert client.get("/docs").status_code == 404


def test_openapi_para_dast(client):
    esquema = client.get("/openapi.json").json()
    assert esquema["components"]["securitySchemes"]["HTTPBearer"]["scheme"] == "bearer"
    esperadas = {
        ("get", "/health"): False,
        ("post", "/auth/register"): False,
        ("post", "/auth/login"): False,
        ("get", "/me"): True,
        ("get", "/drivers/search"): True,
        ("get", "/vehicles"): True,
        ("get", "/trips"): True,
        ("get", "/trips/{trip_id}"): True,
        ("post", "/trips/import"): True,
        ("get", "/documents"): True,
        ("post", "/webhooks/test"): True,
        ("get", "/admin/users"): True,
    }
    presentes = {(m, ruta) for ruta, ops in esquema["paths"].items() for m in ops}
    assert presentes == set(esperadas)
    for (metodo, ruta), protegida in esperadas.items():
        operacion = esquema["paths"][ruta][metodo]
        assert bool(operacion.get("security")) is protegida, ruta
        if protegida:
            assert "401" in operacion["responses"], ruta


def test_login_legitimo_con_clave_del_entorno(client, claves):
    respuesta = client.post("/auth/login", json={"email": ANA, "password": claves["usuario"]})
    assert respuesta.status_code == 200
