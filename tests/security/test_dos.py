"""Agotamiento de recursos: conexiones que no terminan de enviar, tamaño de URL y conexiones de BD."""

import asyncio
import socket
import threading
import time
from contextlib import contextmanager

import pytest
import uvicorn
import yaml
from conftest import ANA, RAIZ
from fleetsec import __main__, middleware, security, server
from fleetsec.ssrf import FetchResult


@pytest.fixture
def servidor(app, monkeypatch):
    """uvicorn real con las opciones de producción y plazos cortos."""
    monkeypatch.setattr(server, "HEADER_TIMEOUT_SECONDS", 0.4)
    monkeypatch.setattr(middleware, "BODY_TIMEOUT_SECONDS", 0.4)

    @contextmanager
    def arrancar():
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            puerto = s.getsockname()[1]
        instancia = uvicorn.Server(uvicorn.Config(app, lifespan="off", **server.server_options("127.0.0.1", puerto)))
        hilo = threading.Thread(target=lambda: asyncio.run(instancia.serve()), daemon=True)
        hilo.start()
        for _ in range(200):
            if instancia.started:
                break
            time.sleep(0.01)
        try:
            yield puerto
        finally:
            instancia.should_exit = True
            instancia.force_exit = True
            hilo.join(5)

    return arrancar


def _conectar(puerto, datos=b""):
    conexion = socket.create_connection(("127.0.0.1", puerto), timeout=5)
    if datos:
        conexion.sendall(datos)
    return conexion


def _hasta_el_cierre(conexion) -> bytes:
    """Lee hasta que el servidor cierra. Si no cierra, el timeout hace fallar la prueba."""
    recibido = b""
    try:
        while trozo := conexion.recv(4096):
            recibido += trozo
    except ConnectionResetError:
        pass
    finally:
        conexion.close()
    return recibido


@pytest.mark.parametrize(
    "parcial",
    [b"", b"GET /health HTTP/1.1\r\nHost: x\r\n", b"POST /auth/login HT"],
    ids=["sin-datos", "cabeceras", "linea"],
)
def test_cabeceras_incompletas_se_cierran(servidor, parcial):
    with servidor() as puerto:
        assert _hasta_el_cierre(_conectar(puerto, parcial)) == b""


def test_el_goteo_de_cabeceras_no_renueva_el_plazo(servidor):
    with servidor() as puerto:
        conexion = _conectar(puerto, b"GET /health HTTP/1.1\r\n")
        inicio = time.monotonic()
        with pytest.raises(OSError):
            while time.monotonic() - inicio < 5:
                conexion.sendall(b"X-Lenta: 1\r\n")
                time.sleep(0.05)
        conexion.close()


def test_segunda_peticion_a_medias_en_keep_alive(servidor):
    with servidor() as puerto:
        conexion = _conectar(puerto, b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
        assert conexion.recv(4096).startswith(b"HTTP/1.1 200")
        conexion.sendall(b"GET /health HTTP/1.1\r\n")
        inicio = time.monotonic()
        _hasta_el_cierre(conexion)
        assert time.monotonic() - inicio < 3


@pytest.mark.parametrize(
    "peticion",
    [
        b"Content-Length: 1000\r\n\r\n{",
        b"Transfer-Encoding: chunked\r\n\r\n1\r\n{\r\n",
    ],
    ids=["content-length", "fragmentos"],
)
def test_cuerpo_a_medias_es_408_y_cierra(servidor, peticion):
    cabecera = b"POST /auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
    with servidor() as puerto:
        assert _hasta_el_cierre(_conectar(puerto, cabecera + peticion)).startswith(b"HTTP/1.1 408")


def test_rechazo_temprano_cierra_la_conexion(servidor):
    with servidor() as puerto:
        peticion = b"POST /auth/login HTTP/1.1\r\nHost: x\r\nContent-Length: 999999\r\n\r\n"
        respuesta = _hasta_el_cierre(_conectar(puerto, peticion))
    assert respuesta.startswith(b"HTTP/1.1 413")
    assert b"connection: close" in respuesta


def test_conexiones_acotadas_con_cupo_para_el_healthcheck(servidor, monkeypatch):
    monkeypatch.setattr(server, "HEADER_TIMEOUT_SECONDS", 5)
    monkeypatch.setattr(server, "MAX_CONNECTIONS", 3)
    monkeypatch.setattr(server, "LOCAL_RESERVE", 1)
    local = server._es_local
    peticion = b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    with servidor() as puerto:
        monkeypatch.setattr(server, "_es_local", lambda _: False)
        retenidas = [_conectar(puerto, b"GET /health HTTP/1.1\r\n") for _ in range(3)]
        time.sleep(0.1)
        inicio = time.monotonic()
        assert _hasta_el_cierre(_conectar(puerto, peticion)) == b""
        assert time.monotonic() - inicio < 2
        monkeypatch.setattr(server, "_es_local", local)
        assert _hasta_el_cierre(_conectar(puerto, peticion)).startswith(b"HTTP/1.1 200")
        for conexion in retenidas:
            conexion.close()


def test_solo_loopback_es_local():
    assert server._es_local(("127.0.0.1", 1)) and server._es_local(("::1", 1, 0, 0))
    assert not server._es_local(("172.18.0.1", 1)) and not server._es_local(None)


def test_el_arranque_usa_las_opciones_acotadas(entorno, monkeypatch):
    capturado = {}
    monkeypatch.setattr(__main__.uvicorn, "run", lambda app, **opciones: capturado.update(opciones))
    monkeypatch.setattr(__main__, "create_app", lambda _: None)
    monkeypatch.setattr(__main__, "get_settings", lambda: None)
    __main__.main()
    assert capturado["http"] is server.BoundedH11Protocol
    assert capturado["proxy_headers"] is False


def test_descriptores_por_encima_del_limite_de_conexiones():
    servicio = yaml.safe_load((RAIZ / "docker-compose.yml").read_text())["services"]["app"]
    descriptores = servicio["ulimits"]["nofile"]
    assert descriptores["soft"] == descriptores["hard"] >= 2 * (server.MAX_CONNECTIONS + server.LOCAL_RESERVE)


@pytest.mark.parametrize(("largo", "estado"), [(2048, 200), (2049, 414)], ids=["en-el-limite", "un-byte-mas"])
def test_limite_exacto_de_url(client, largo, estado):
    consulta = "q=" + "a" * (largo - len("/health") - len("q="))
    assert client.get(f"/health?{consulta}").status_code == estado


@pytest.mark.parametrize(("parametros", "estado"), [(50, 200), (51, 414)])
def test_limite_exacto_de_parametros(client, parametros, estado):
    assert client.get("/health?" + "&".join(["a=1"] * parametros)).status_code == estado


def _coste_ms(consulta: bytes) -> float:
    """El mejor de varios intentos: la carga de la máquina solo puede sumar tiempo."""
    scope = {"path": "/health", "query_string": consulta}
    tiempos = []
    for _ in range(15):
        inicio = time.perf_counter()
        middleware.prepare_log_fields(scope)
        tiempos.append(time.perf_counter() - inicio)
    return min(tiempos) * 1000


@pytest.mark.parametrize(
    ("consulta", "tope_ms"),
    [
        (b"&" * 8100, 2),
        (b"&" * 2000, 2),
        (b"&q=%25" * 1350, 2),
        (b"&".join([b"q=%25"] * 50), 15),
        (b"&".join([b"a=" + b"%2541" * 7] * 50), 15),
    ],
    ids=["8k-ampersand", "2k-ampersand", "8k-porcentaje", "maximo-parametros", "maximo-codificado"],
)
def test_coste_de_preparar_el_log(consulta, tope_ms):
    assert _coste_ms(consulta) < tope_ms


@pytest.fixture
def pool(app):
    return app.state.session_factory.kw["bind"].pool


def test_login_no_retiene_conexion_mientras_verifica(client, claves, pool, monkeypatch):
    ocupadas = []
    original = security._hasher

    class Espia:
        def verify(self, hash_, clave):
            ocupadas.append(pool.checkedout())
            return original.verify(hash_, clave)

    monkeypatch.setattr(security, "_hasher", Espia())
    assert client.post("/auth/login", json={"email": ANA, "password": claves["usuario"]}).status_code == 200
    assert ocupadas == [0]


def test_webhook_no_retiene_conexion_durante_la_peticion(app, client, auth, pool, monkeypatch):
    ocupadas = []

    class Espia:
        def fetch(self, url):
            ocupadas.append(pool.checkedout())
            return FetchResult(200, "text/plain", "ok")

    monkeypatch.setitem(app.state._state, "fetcher", Espia())
    respuesta = client.post("/webhooks/test", json={"url": "http://a.example/"}, headers=auth())
    assert respuesta.status_code == 200
    assert ocupadas == [0]
