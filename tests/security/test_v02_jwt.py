"""V-02: validación de JWT."""

import base64
import json
import secrets
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fleetsec.config import Settings
from pydantic import ValidationError


def _claims(**cambios) -> dict:
    ahora = datetime.now(UTC)
    claims = {
        "sub": "1",
        "iss": "fleetsec-api",
        "aud": "fleetsec-clients",
        "iat": ahora,
        "exp": ahora + timedelta(minutes=5),
    }
    claims.update(cambios)
    return {k: v for k, v in claims.items() if v is not None}


def _me(client, token):
    return client.get("/me", headers={"Authorization": f"Bearer {token}"})


def _b64(dato: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(dato).encode()).rstrip(b"=").decode()


@pytest.mark.parametrize("alg", ["none", "None", "NONE", "nOnE"])
def test_alg_none_rechazado(client, alg):
    claims = _claims()
    claims["iat"], claims["exp"] = int(claims["iat"].timestamp()), int(claims["exp"].timestamp())
    token = f"{_b64({'alg': alg, 'typ': 'JWT'})}.{_b64(claims)}."
    assert _me(client, token).status_code == 401


def test_firma_vacia_rechazada(client, tokens):
    cabecera, cuerpo, _ = tokens["ana"].split(".")
    assert _me(client, f"{cabecera}.{cuerpo}.").status_code == 401


def test_firma_con_otra_clave_rechazada(client):
    assert _me(client, jwt.encode(_claims(), secrets.token_hex(32), algorithm="HS256")).status_code == 401


def test_algoritmo_distinto_con_la_misma_clave_rechazado(client, claves):
    token = jwt.encode(_claims(), claves["jwt"], algorithm="HS512")
    assert _me(client, token).status_code == 401


@pytest.mark.parametrize(
    "cambios",
    [
        {"exp": None},
        {"iss": None},
        {"aud": None},
        {"iat": None},
        {"sub": None},
        {"exp": datetime.now(UTC) - timedelta(seconds=5)},
        {"iss": "otro-emisor"},
        {"aud": "otra-audiencia"},
        {"sub": "no-numerico"},
        {"sub": "999999"},
    ],
    ids=str,
)
def test_claims_obligatorios(client, claves, cambios):
    token = jwt.encode(_claims(**cambios), claves["jwt"], algorithm="HS256")
    assert _me(client, token).status_code == 401


def test_sin_token_o_malformado(client):
    assert client.get("/me").status_code == 401
    assert _me(client, "no.es.jwt").status_code == 401


@pytest.mark.parametrize("clave", ["", "corta", "a" * 64, "ab" * 32, "change-me-" + secrets.token_hex(32)], ids=len)
def test_clave_debil_impide_configurar(entorno, clave):
    with pytest.raises(ValidationError) as error:
        Settings(**{**entorno, "jwt_signing_key": clave})
    if clave:
        assert clave not in str(error.value)


def test_token_legitimo(client, auth):
    respuesta = client.get("/me", headers=auth("ana"))
    assert respuesta.status_code == 200
    assert respuesta.json()["email"] == "ana@fleetsec.example"
