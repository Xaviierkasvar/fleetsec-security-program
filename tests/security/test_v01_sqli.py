"""V-01: inyección SQL en la búsqueda."""

import pytest
from conftest import ADMIN, ANA

PAYLOADS = [
    "' OR '1'='1",
    "' UNION SELECT id, password_hash FROM users--",
    "'; DROP TABLE users;--",
    "%' AND 1=CAST((SELECT email FROM users LIMIT 1) AS int)--",
    "\\' OR 1=1--",
]


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payload_se_trata_como_texto(client, auth, payload):
    respuesta = client.get("/drivers/search", params={"q": payload}, headers=auth())
    assert respuesta.status_code == 200
    assert respuesta.json() == []


@pytest.mark.parametrize("comodin", ["%", "_"])
def test_comodines_like_no_devuelven_todo(client, auth, comodin):
    assert client.get("/drivers/search", params={"q": comodin}, headers=auth()).json() == []


def test_byte_nulo_rechazado(client, auth):
    assert client.get("/drivers/search?q=a%00b", headers=auth()).status_code == 422


def test_tabla_intacta_y_busqueda_legitima(client, auth, claves):
    client.get("/drivers/search", params={"q": "'; DROP TABLE users;--"}, headers=auth())
    respuesta = client.get("/drivers/search", params={"q": "ana fict"}, headers=auth())
    assert respuesta.status_code == 200
    assert [d["full_name"] for d in respuesta.json()] == ["Ana Ficticia"]
    assert set(respuesta.json()[0]) == {"id", "full_name"}


def test_login_no_es_inyectable(client, claves):
    for email in ("' OR '1'='1", f"{ADMIN}'--"):
        respuesta = client.post("/auth/login", json={"email": email, "password": "x"})
        assert respuesta.status_code in (401, 422)
    assert client.post("/auth/login", json={"email": ANA, "password": claves["usuario"]}).status_code == 200
