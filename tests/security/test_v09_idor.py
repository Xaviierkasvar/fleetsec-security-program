"""V-09: autorización por propietario y por rol."""

import pytest


def _viajes(client, auth, quien):
    return client.get("/trips", headers=auth(quien)).json()


def test_viaje_ajeno_es_404_igual_que_inexistente(client, auth):
    ajeno = _viajes(client, auth, "beto")[0]["id"]
    respuesta = client.get(f"/trips/{ajeno}", headers=auth("ana"))
    inexistente = client.get("/trips/2000000000", headers=auth("ana"))
    assert respuesta.status_code == inexistente.status_code == 404
    assert respuesta.json() == inexistente.json()


def test_ni_el_admin_lee_viajes_ajenos(client, auth):
    ajeno = _viajes(client, auth, "beto")[0]["id"]
    assert client.get(f"/trips/{ajeno}", headers=auth("admin")).status_code == 404


def test_listado_solo_propio(client, auth):
    yo = client.get("/me", headers=auth("ana")).json()["id"]
    assert {v["owner_id"] for v in _viajes(client, auth, "ana")} == {yo}


def test_viaje_propio(client, auth):
    propio = _viajes(client, auth, "ana")[0]["id"]
    assert client.get(f"/trips/{propio}", headers=auth("ana")).status_code == 200


@pytest.mark.parametrize("identificador", ["0", "-1", "99999999999", "1 OR 1=1"])
def test_identificador_no_valido(client, auth, identificador):
    assert client.get(f"/trips/{identificador}", headers=auth()).status_code == 422


@pytest.mark.parametrize("ruta", ["/me", "/drivers/search?q=a", "/vehicles", "/trips", "/trips/1", "/admin/users"])
def test_sin_token(client, ruta):
    assert client.get(ruta).status_code == 401


def test_admin_users_exige_rol(client, auth):
    assert client.get("/admin/users", headers=auth("ana")).status_code == 403
    respuesta = client.get("/admin/users", headers=auth("admin"))
    assert respuesta.status_code == 200
    assert "admin@fleetsec.example" in {u["email"] for u in respuesta.json()}
    assert not {"password_hash", "national_id", "phone"} & set(respuesta.json()[0])


def test_vehiculos(client, auth):
    assert client.get("/vehicles", headers=auth()).status_code == 200
