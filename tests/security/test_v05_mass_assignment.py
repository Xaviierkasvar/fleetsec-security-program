"""V-05: asignación masiva."""

import secrets

import pytest


@pytest.mark.parametrize("extra", [{"role": "admin"}, {"id": 1}, {"password_hash": "x"}, {"is_admin": True}], ids=str)
def test_campos_extra_rechazados(client, alta, extra):
    datos = alta(**extra)
    respuesta = client.post("/auth/register", json=datos)
    assert respuesta.status_code == 422
    assert datos["password"] not in respuesta.text
    # No se creó la cuenta.
    login = client.post("/auth/login", json={"email": datos["email"], "password": datos["password"]})
    assert login.status_code == 401


def test_extra_rechazado_en_login_y_webhook(client, auth):
    login = client.post("/auth/login", json={"email": "ana@fleetsec.example", "password": "x", "role": "admin"})
    assert login.status_code == 422
    webhook = client.post("/webhooks/test", json={"url": "http://a.example/", "follow": True}, headers=auth())
    assert webhook.status_code == 422


def test_registro_legitimo_es_driver(client, alta):
    datos = alta()
    respuesta = client.post("/auth/register", json=datos)
    assert respuesta.status_code == 201
    assert respuesta.json()["role"] == "driver"
    assert "password" not in respuesta.text
    token = client.post("/auth/login", json={"email": datos["email"], "password": datos["password"]}).json()
    assert token["token_type"] == "bearer"
    perfil = client.get("/me", headers={"Authorization": f"Bearer {token['access_token']}"})
    assert perfil.json()["national_id"] == datos["national_id"]


def test_correo_duplicado(client, alta):
    datos = alta()
    assert client.post("/auth/register", json=datos).status_code == 201
    assert client.post("/auth/register", json={**datos, "email": datos["email"].upper()}).status_code == 409


def test_contrasena_almacenada_con_argon2id(app, client, alta):
    from fleetsec import repositories

    datos = alta()
    client.post("/auth/register", json=datos)
    with app.state.session_factory() as session:
        usuario = repositories.user_by_email(session, datos["email"])
    assert usuario.password_hash.startswith("$argon2id$")


def test_error_de_validacion_no_devuelve_lo_recibido(client, alta):
    corta = "Corta-" + secrets.token_hex(2)
    respuesta = client.post("/auth/register", json=alta(password=corta))
    assert respuesta.status_code == 422
    assert corta not in respuesta.text
    assert all(set(e) == {"loc", "msg", "type"} for e in respuesta.json()["detail"])
