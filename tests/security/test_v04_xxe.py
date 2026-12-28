"""V-04: XXE y expansión de entidades en la importación de viajes."""

import pytest
from fleetsec import xml_import

VIAJE = "<origin>Bogota</origin><destination>Tunja</destination><distance_km>140</distance_km>"


def _importar(client, auth, cuerpo, tipo="application/xml"):
    return client.post("/trips/import", content=cuerpo, headers={**auth(), "Content-Type": tipo})


@pytest.mark.parametrize(
    "cuerpo",
    [
        (
            '<!DOCTYPE trip [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
            "<trip><origin>&x;</origin><destination>b</destination><distance_km>1</distance_km></trip>"
        ),
        (
            '<!DOCTYPE trip [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>'
            "<trip><origin>&b;</origin><destination>b</destination><distance_km>1</distance_km></trip>"
        ),
        f'<!DOCTYPE trip SYSTEM "http://169.254.169.254/x.dtd"><trip>{VIAJE}</trip>',
        f"<!DOCTYPE trip><trip>{VIAJE}</trip>",
    ],
    ids=["entidad-externa", "expansion", "dtd-externa", "dtd-vacia"],
)
def test_dtd_y_entidades_rechazadas(client, auth, cuerpo):
    respuesta = _importar(client, auth, cuerpo)
    assert respuesta.status_code == 400
    assert "DTD" in respuesta.json()["detail"]
    assert "root:" not in respuesta.text


def test_dtd_en_utf16_rechazada(client, auth):
    cuerpo = f'<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE trip><trip>{VIAJE}</trip>'.encode("utf-16")
    assert _importar(client, auth, cuerpo).status_code == 400


@pytest.mark.parametrize(
    "cuerpo",
    [
        "<trip>",
        "",
        f"<otro>{VIAJE}</otro>",
        f"<trip>{VIAJE}<owner_id>1</owner_id></trip>",
        f'<trip owner_id="1">{VIAJE}</trip>',
        "<trip><origin><a/></origin><destination>b</destination><distance_km>1</distance_km></trip>",
        "<trip><origin>a</origin><destination>b</destination><distance_km>nan</distance_km></trip>",
        "<trip><origin>a</origin><destination>b</destination><distance_km>-4</distance_km></trip>",
    ],
)
def test_estructura_estricta(client, auth, cuerpo):
    assert _importar(client, auth, cuerpo).status_code == 400


def test_tipo_de_contenido(client, auth):
    assert _importar(client, auth, f"<trip>{VIAJE}</trip>", "text/plain").status_code == 415


def test_importacion_legitima(client, auth):
    respuesta = _importar(client, auth, f'<?xml version="1.0"?><trip>{VIAJE}</trip>')
    assert respuesta.status_code == 201
    viaje = respuesta.json()
    assert (viaje["origin"], viaje["destination"], viaje["distance_km"]) == ("Bogota", "Tunja", 140)
    assert client.get(f"/trips/{viaje['id']}", headers=auth()).status_code == 200


def test_entidades_rechazadas_aunque_fallara_el_bloqueo_de_dtd(client, auth, monkeypatch):
    """Segunda capa: se desactiva forbid_dtd para comprobar que forbid_entities basta."""
    original = xml_import.fromstring
    monkeypatch.setattr(xml_import, "fromstring", lambda cuerpo, **kw: original(cuerpo, **{**kw, "forbid_dtd": False}))
    cuerpo = (
        '<!DOCTYPE trip [<!ENTITY x "interna">]>'
        "<trip><origin>&x;</origin><destination>b</destination><distance_km>1</distance_km></trip>"
    )
    assert _importar(client, auth, cuerpo).status_code == 400
