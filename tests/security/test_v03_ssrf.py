"""V-03: SSRF en /webhooks/test."""

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fleetsec.ssrf import SafeFetcher, is_public_address
from tls_falso import ServidorTLS, certificado

IP_PUBLICA = "93.184.216.34"
PERMITIDOS = frozenset(
    {
        "hooks.fleetsec.example",
        "hooks.fleetsec.example:8443",
        "localhost",
        "127.0.0.1",
        "169.254.169.254",
        "[::1]",
        "2130706433",
    }
)


class _Destino(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.peticiones.append((self.path, self.headers["Host"]))
        if self.path == "/redirige":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        if self.path == "/lento":
            self.send_response(200)
            self.end_headers()
            try:
                # Gotea mucho más de lo que dura cualquier plazo de la prueba.
                for _ in range(300):
                    self.wfile.write(b".")
                    self.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass
            return
        cuerpo = b"x" * 5000 if self.path == "/grande" else b"respuesta correcta"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def destino():
    servidor = ThreadingHTTPServer(("127.0.0.1", 0), _Destino)
    servidor.daemon_threads = True
    servidor.peticiones = []
    hilo = threading.Thread(target=servidor.serve_forever, args=(0.05,), daemon=True)
    hilo.start()
    yield servidor
    servidor.shutdown()
    servidor.server_close()


@pytest.fixture
def red(app, destino, monkeypatch):
    """Sustituye DNS y marcado: la IP pública validada se atiende con un servidor local."""

    class Red:
        def __init__(self):
            self.respuestas = [[IP_PUBLICA]]
            self.consultas: list[str] = []
            self.marcadas: list[str] = []

        def resolver(self, host, port):
            self.consultas.append(host)
            return self.respuestas[min(len(self.consultas), len(self.respuestas)) - 1]

        def dialer(self, ip, port, timeout):
            self.marcadas.append(ip)
            return socket.create_connection(destino.server_address, timeout=timeout)

    falsa = Red()
    destino.peticiones.clear()
    fetcher = SafeFetcher(PERMITIDOS, resolver=falsa.resolver, dialer=falsa.dialer, timeout=1.0, max_bytes=4096)
    monkeypatch.setitem(app.state._state, "fetcher", fetcher)
    return falsa


def _probar(client, auth, url):
    return client.post("/webhooks/test", json={"url": url}, headers=auth())


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://localhost/",
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://[::1]/",
        "http://2130706433/",
    ],
)
def test_direcciones_internas_bloqueadas_aunque_esten_en_la_lista(app, client, auth, monkeypatch, url):
    # Resolución real; si algo llegara a marcar, la prueba falla.
    def prohibido(*_):
        raise AssertionError("no debe abrirse ninguna conexión")

    monkeypatch.setitem(app.state._state, "fetcher", SafeFetcher(PERMITIDOS, dialer=prohibido))
    assert _probar(client, auth, url).status_code == 400


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "gopher://hooks.fleetsec.example/",
        "ftp://hooks.fleetsec.example/",
        "http://otro.fleetsec.example/",
        "http://hooks.fleetsec.example.atacante.example/",
        "http://hooks.fleetsec.example@169.254.169.254/",
        "http://10.0.2.45#@hooks.fleetsec.example/",
        "http://169.254.169.254\\@hooks.fleetsec.example/",
        "http://hooks.fleetsec.example:6379/",
        "http://hooks.fleetsec.example:99999/",
        "http:///sin-host",
        "http://hooks.fleetsec.example/\r\nX-Inyectada: 1",
    ],
)
def test_url_fuera_de_politica(client, auth, red, url):
    assert _probar(client, auth, url).status_code == 400
    assert red.marcadas == []


@pytest.mark.parametrize(
    "direccion",
    [
        "10.0.2.45",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.53",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "::",
        "fe80::1",
        "fd00:ec2::254",
        "::ffff:169.254.169.254",
        "2002:a9fe:a9fe::1",
        "64:ff9b::a9fe:a9fe",
        "no-es-una-ip",
    ],
)
def test_rangos_no_publicos(client, auth, red, direccion):
    assert not is_public_address(direccion)
    red.respuestas = [[IP_PUBLICA, direccion]]
    assert _probar(client, auth, "http://hooks.fleetsec.example/").status_code == 400
    assert red.marcadas == []


@pytest.mark.parametrize("direccion", [IP_PUBLICA, "2606:4700:4700::1111"])
def test_direcciones_publicas(direccion):
    assert is_public_address(direccion)


def test_rebinding_no_cambia_la_ip_validada(client, auth, red):
    red.respuestas = [[IP_PUBLICA], ["169.254.169.254"]]
    assert _probar(client, auth, "http://hooks.fleetsec.example/").status_code == 200
    assert len(red.consultas) == 1
    assert red.marcadas == [IP_PUBLICA]


def test_redireccion_no_se_sigue(client, auth, red, destino):
    respuesta = _probar(client, auth, "http://hooks.fleetsec.example/redirige")
    assert respuesta.status_code == 400
    assert len(destino.peticiones) == 1
    assert len(red.marcadas) == 1


def test_respuesta_demasiado_grande(client, auth, red):
    assert _probar(client, auth, "http://hooks.fleetsec.example/grande").status_code == 502


def test_plazo_total_con_respuesta_por_goteo(app, client, auth, red, monkeypatch):
    # El timeout por operación es muy superior al ritmo del goteo: solo puede cortar el plazo total.
    monkeypatch.setattr(app.state.fetcher, "timeout", 2.0)
    inicio = time.monotonic()
    respuesta = _probar(client, auth, "http://hooks.fleetsec.example/lento")
    assert (respuesta.status_code, respuesta.json()["detail"]) == (502, "Tiempo de espera agotado")
    # Sin plazo total tardaría los 30 s del goteo.
    assert time.monotonic() - inicio < 15


def test_webhook_legitimo(client, auth, red, destino):
    respuesta = _probar(client, auth, "http://hooks.fleetsec.example:8443/estado?v=1")
    assert respuesta.status_code == 200
    assert respuesta.json() == {"status_code": 200, "content_type": "text/plain", "body": "respuesta correcta"}
    assert destino.peticiones == [("/estado?v=1", "hooks.fleetsec.example:8443")]


def test_requiere_autenticacion(client):
    assert client.post("/webhooks/test", json={"url": "http://hooks.fleetsec.example/"}).status_code == 401


def test_site_local_ipv6_rechazada(client, auth, red):
    assert not is_public_address("fec0::1")
    red.respuestas = [["fec0::1"]]
    assert _probar(client, auth, "http://hooks.fleetsec.example/").status_code == 400
    assert red.marcadas == []


def test_certificado_no_confiable_es_502(app, client, auth, monkeypatch, tmp_path):
    # El nombre coincide: solo falla la confianza en la cadena.
    servidor = ServidorTLS(*certificado(tmp_path, "hooks.fleetsec.example"))
    fetcher = SafeFetcher(
        PERMITIDOS,
        resolver=lambda *_: [IP_PUBLICA],
        dialer=lambda ip, port, timeout: socket.create_connection(("127.0.0.1", servidor.puerto), timeout=timeout),
    )
    monkeypatch.setitem(app.state._state, "fetcher", fetcher)
    try:
        respuesta = _probar(client, auth, "https://hooks.fleetsec.example/")
    finally:
        servidor.cerrar()
    assert respuesta.status_code == 502
    assert servidor.handshakes == 0
