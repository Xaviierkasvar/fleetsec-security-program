"""V-06: path traversal en la descarga de documentos."""

import os
from urllib.parse import quote

import pytest
from fleetsec.documents import DocumentUnavailable, read_document
from fleetsec.models import Document


@pytest.mark.parametrize(
    "consulta",
    [
        "../../../../etc/passwd",
        "..%2F..%2F..%2Fetc%2Fpasswd",
        "..%252F..%252Fetc%252Fpasswd",
        "%2Fetc%2Fpasswd",
        "....//....//etc/passwd",
        "..\\..\\etc\\passwd",
        "manual-conductor.txt%00.png",
        "..",
        ".",
    ],
)
def test_recorrido_rechazado(client, auth, consulta):
    respuesta = client.get(f"/documents?file={consulta}", headers=auth())
    assert respuesta.status_code == 404
    assert "root:" not in respuesta.text


@pytest.fixture
def enlaces(app, documentos, tmp_path):
    """Enlaces simbólicos registrados como documento común: hacia fuera y hacia dentro."""
    secreto = tmp_path / "externo.txt"
    secreto.write_text("contenido fuera de la carpeta")
    nombres = {"enlace-fuera.txt": secreto, "enlace-dentro.txt": documentos / "licencia-beto.txt"}
    with app.state.session_factory() as session:
        for nombre, objetivo in nombres.items():
            (documentos / nombre).symlink_to(objetivo)
            session.add(Document(filename=nombre, owner_id=None))
        session.commit()
    yield list(nombres)
    with app.state.session_factory() as session:
        for nombre in nombres:
            (documentos / nombre).unlink()
            session.delete(session.get(Document, nombre))
        session.commit()


def test_enlaces_simbolicos_no_se_siguen(client, auth, documentos, enlaces):
    for nombre in enlaces:
        assert client.get("/documents", params={"file": nombre}, headers=auth()).status_code == 404
        with pytest.raises(DocumentUnavailable):
            read_document(documentos, nombre)


@pytest.mark.parametrize("nombre", ["../externo.txt", "/etc/passwd", "sub/fichero", "", "no-existe.txt"])
def test_lectura_contenida(documentos, nombre):
    with pytest.raises(DocumentUnavailable):
        read_document(documentos, nombre)


def test_documento_ajeno_o_no_registrado(client, auth, documentos):
    suelto = documentos / "sin-registro.txt"
    suelto.write_text("x")
    try:
        for nombre in ("licencia-beto.txt", quote(suelto.name)):
            assert client.get(f"/documents?file={nombre}", headers=auth("ana")).status_code == 404
    finally:
        suelto.unlink()


@pytest.mark.parametrize("nombre", ["manual-conductor.txt", "licencia-ana.txt"])
def test_descarga_legitima(client, auth, documentos, nombre):
    respuesta = client.get("/documents", params={"file": nombre}, headers=auth("ana"))
    assert respuesta.status_code == 200
    assert respuesta.content == (documentos / nombre).read_bytes()
    assert respuesta.headers["content-disposition"] == f'attachment; filename="{nombre}"'


def test_ruta_canonica_contiene_sin_depender_de_o_nofollow(documentos, enlaces, monkeypatch):
    """Segunda capa: sin O_NOFOLLOW, un enlace hacia fuera sigue sin leerse."""
    monkeypatch.setattr(os, "O_NOFOLLOW", 0)
    with pytest.raises(DocumentUnavailable):
        read_document(documentos, "enlace-fuera.txt")
