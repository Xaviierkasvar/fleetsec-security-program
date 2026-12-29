"""V-08: datos personales y secretos fuera de los logs."""

import json
import logging
import os
import secrets
import socket
import subprocess
import sys
import time

import httpx
import pytest
from conftest import ANA, RAIZ
from fleetsec import middleware
from fleetsec.logging_config import configure_logging
from fleetsec.redaction import is_sqli_suspect, redact, redact_query, redact_url_part

CEDULA = "1023456789"
TELEFONO = "+573105551234"
CORREO = "persona.ficticia@fleetsec.example"
CLAVE = "Zz-" + secrets.token_urlsafe(12)
TOKEN = ".".join(("eyJ" + secrets.token_urlsafe(12), secrets.token_urlsafe(20), secrets.token_urlsafe(24)))
SENSIBLES = (CEDULA, TELEFONO, "3105551234", CORREO, CLAVE, TOKEN)
# Trozos de un valor sensible: ninguno puede quedar en el log.
A, B, C = "Primera", "Segunda", "Tercera"
NIVELES = (logging.DEBUG, logging.INFO, logging.WARNING, logging.ERROR, logging.CRITICAL)


def _sin_pii(texto: str):
    for dato in SENSIBLES:
        assert dato not in texto, f"filtrado: {dato[:6]}..."


@pytest.fixture
def registros(capsys, app):
    configure_logging("DEBUG")
    capsys.readouterr()

    def leer() -> list[dict]:
        return [json.loads(linea) for linea in capsys.readouterr().out.splitlines()]

    yield leer
    configure_logging("INFO")


@pytest.mark.parametrize("nivel", NIVELES, ids=logging.getLevelName)
@pytest.mark.parametrize("nombre", ["", "fleetsec.prueba", "libreria.externa", "uvicorn.error", "uvicorn.access"])
def test_redaccion_en_todos_los_niveles(registros, nivel, nombre):
    logger = logging.getLogger(nombre or None)
    previo = logger.level
    logger.setLevel(logging.DEBUG)
    try:
        logger.log(nivel, f"cc {CEDULA} tel {TELEFONO} mail {CORREO} password={CLAVE} Bearer {TOKEN}")
        logger.log(nivel, "args %s %s %s", CEDULA, TELEFONO, CORREO)
        logger.log(nivel, "dict %s", {"password": CLAVE, "token": TOKEN, "cedula": int(CEDULA)})
        logger.log(nivel, "json %s", json.dumps({"password": CLAVE, "national_id": CEDULA, "phone": TELEFONO}))
        logger.log(nivel, "%(correo)s", {"correo": CORREO})
        logger.log(nivel, "mal formado %d", CORREO)
        try:
            raise ValueError(f"fallo con {CEDULA} {CORREO} password={CLAVE} {TOKEN}")
        except ValueError:
            logger.log(nivel, "con excepcion %s", TELEFONO, exc_info=True, stack_info=True)
    finally:
        logger.setLevel(previo)
    lineas = registros()
    assert len(lineas) == 7
    assert {linea["level"] for linea in lineas} == {logging.getLevelName(nivel)}
    assert "exception" in lineas[-1]
    _sin_pii(json.dumps(lineas))


@pytest.mark.parametrize(
    "texto",
    [
        "310 555 1234",
        "310-555-1234",
        "(310) 555 1234",
        "+57 310 555 1234",
        "1.023.456.789",
        "CC1023456789",
        "persona.ficticia%40fleetsec.example",
        "Authorization: Basic dXN1YXJpbzpjbGF2ZQ==",
        f"redis://:{'clave-ficticia'}@redis:6379/0",
        "'password': 'frase con varios espacios'",
        '{"full_name": "Persona Ficticia"}',
        "nombre_completo='Persona Ficticia'",
    ],
)
def test_variantes_de_formato(texto):
    salida = redact(texto)
    for resto in ("555", "023", "ficticia%40", "dXN1", "clave-ficticia", "varios", "Persona"):
        assert resto not in salida


def test_texto_sin_pii_se_conserva():
    texto = "viaje 12 de 415 km el 2026-12-27 desde 10.0.2.45 con ' UNION SELECT 1--"
    assert redact(texto) == texto


def test_access_log_cumple_el_contrato(client, auth, registros):
    client.get("/drivers/search", params={"q": f"' OR '1'='1 {CORREO} {CEDULA}"}, headers=auth())
    linea = next(r for r in registros() if r["logger"] == "fleetsec.access")
    campos = {"timestamp", "level", "logger", "event", "method", "path", "query", "status", "src_ip"}
    assert campos | {"user_id", "request_id"} <= set(linea)
    assert linea["query"] == "q=' OR '1'='1 [EMAIL] [CEDULA]"
    assert (linea["method"], linea["path"], linea["status"], linea["src_ip"]) == (
        "GET",
        "/drivers/search",
        200,
        "203.0.113.10",
    )
    assert isinstance(linea["user_id"], int)
    assert linea["timestamp"].endswith("+00:00")


def test_eventos_de_seguridad_llevan_contexto(client, registros):
    client.post("/auth/login", json={"email": ANA, "password": CLAVE})
    lineas = registros()
    evento = next(r for r in lineas if r["event"] == "login fallido")
    acceso = next(r for r in lineas if r["logger"] == "fleetsec.access")
    assert evento["src_ip"] == "203.0.113.10"
    assert evento["request_id"] == acceso["request_id"]
    assert (evento["method"], evento["path"]) == ("POST", "/auth/login")


def test_error_no_controlado_no_filtra(app, client, auth, registros, monkeypatch):
    from fleetsec import repositories

    def romper(*_):
        raise RuntimeError(f"fallo interno {CORREO} {CEDULA} token={TOKEN}")

    monkeypatch.setattr(repositories, "list_vehicles", romper)
    respuesta = client.get("/vehicles", headers=auth())
    assert respuesta.status_code == 500
    assert respuesta.json() == {"detail": "Error interno"}
    lineas = registros()
    assert any("RuntimeError" in r.get("exception", "") for r in lineas)
    _sin_pii(json.dumps(lineas))


def test_proceso_real_con_uvicorn(entorno, claves):
    """Arranca la aplicación como en producción y revisa todo lo que escribe."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        puerto = s.getsockname()[1]
    variables = {k.upper(): str(v) for k, v in entorno.items()}
    variables |= {"LOG_LEVEL": "DEBUG", "APP_PORT": str(puerto), "PYTHONPATH": str(RAIZ / "app")}
    proceso = subprocess.Popen(
        [sys.executable, "-m", "fleetsec"],
        env={"PATH": os.environ["PATH"], **variables},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        base = f"http://127.0.0.1:{puerto}"
        for _ in range(200):
            try:
                httpx.get(f"{base}/health", timeout=1)
                break
            except httpx.TransportError:
                time.sleep(0.05)
        httpx.get(f"{base}/no-existe/{CEDULA}/{CORREO}", params={"phone": TELEFONO, "token": TOKEN})
        httpx.get(f"{base}/health?q={CORREO.replace('@', '%2540')}&password={CLAVE}")
        httpx.post(f"{base}/auth/login", json={"email": ANA, "password": CLAVE})
        httpx.post(
            f"{base}/auth/login", content=f'{{"password": "{CLAVE}"', headers={"Content-Type": "application/json"}
        )
        httpx.get(f"{base}/vehicles", headers={"X-Forwarded-For": "9.9.9.9"})
    finally:
        proceso.terminate()
        salida, _ = proceso.communicate(timeout=10)
    lineas = [json.loads(linea) for linea in salida.splitlines()]
    assert any(r["logger"] == "fleetsec.access" and r["path"].startswith("/no-existe/") for r in lineas)
    assert next(r for r in lineas if r["path"] == "/vehicles")["src_ip"] == "127.0.0.1"
    _sin_pii(salida)
    assert "persona.ficticia" not in salida
    assert ANA not in salida


ADVERSARIALES = {
    "letras": "a" * 30000,
    "jwt": "eyJ" * 60000,
    "puntos": "1." * 15000,
    "digitos": "1 " * 15000,
    "mas": "+1" * 15000,
    "claves": 'password="' * 3000,
    "esquemas": "https://" * 4000,
    "arrobas": "a@" * 15000,
    "comilla-espacios": "'" + " " * 30000,
    "or-espacios": "' or" + " " * 30000,
    "parentesis": "' or " + "( " * 15000,
    "union": "union" + "/**/" * 7500,
    "nombre": "a " * 15000 + "1",
    "ampersand": "&" * 8192,
    "pass-pin": "pass pin " * 3000,
}


@pytest.mark.parametrize("texto", ADVERSARIALES.values(), ids=ADVERSARIALES.keys())
def test_redaccion_en_tiempo_lineal(texto):
    tiempos = []
    for _ in range(3):
        inicio = time.perf_counter()
        redact(texto)
        redact_url_part(texto)
        redact_query("q=" + texto, frozenset({"q"}))
        is_sqli_suspect(texto)
        tiempos.append(time.perf_counter() - inicio)
        if tiempos[-1] < 1.0:
            break
    assert min(tiempos) < 1.0


def test_url_demasiado_larga_no_se_redacta(client, registros, monkeypatch):
    def prohibido(*_):
        raise AssertionError("no debe redactarse")

    for nombre in ("redact_query", "redact_url_part", "is_sqli_suspect"):
        monkeypatch.setattr(middleware, nombre, prohibido)
    assert client.get("/health?q=" + "a" * 9000).status_code == 414
    linea = next(r for r in registros() if r["logger"] == "fleetsec.access")
    assert (linea["status"], linea["query"]) == (414, "[DEMASIADO LARGA]")


def _log_de(client, registros, url, **kwargs) -> dict:
    client.get(url, **kwargs)
    return next(r for r in registros() if r["logger"] == "fleetsec.access")


@pytest.mark.parametrize(
    "consulta",
    [
        f"password={A}%26{B}%20{C}",
        f"password={A}+{B}%3B{C}",
        f"new_password={A}%2C{B}%7D{C}",
        f"password%3D{A}%26{B}",
        f"pass%2577ord={A}%26{B}",
        "national_id=1%20023%20456%20789",
        f"clave={A}%20{B}",
        f"jwt={A}.{B}",
    ],
)
def test_valor_sensible_oculto_completo(client, registros, consulta):
    linea = _log_de(client, registros, f"/health?{consulta}&otro=visible")
    for resto in ("Primera", "Segunda", "Tercera", "023", "456", "789"):
        assert resto not in linea["query"]
    assert linea["query"].endswith("=[REDACTADO]&otro=visible")


@pytest.mark.parametrize(
    "texto",
    [
        "1 023 456 789",
        "52 123 456",
        "604 123 4567",
        "(604) 123-4567",
        "clave=MiClave99x",
        "jwt: abc123def",
        "cedula=1 023 456 789",
    ],
)
def test_formatos_con_espacios_y_claves_nuevas(texto):
    salida = redact(f"dato {texto} fin")
    for resto in ("023", "123", "MiClave", "abc123"):
        assert resto not in salida
    assert salida.endswith(" fin")


@pytest.mark.parametrize(
    "nombre",
    [
        "Ana%20Ficticia",
        "Jos%C3%A9+N%C3%BA%C3%B1ez",
        "O%27Brien",
        "O%E2%80%99Brien",
        "Mar%C3%ADa-Jos%C3%A9",
        "Ana+F.+Ficticia",
        "Ficticia%2C+Ana",
        "Ana2+Ficticia",
        "%27Ana%27",
        "Ana%2520Ficticia",
    ],
)
def test_la_busqueda_no_registra_nombres(client, auth, registros, nombre):
    for ruta in ("/drivers/search", "/drivers/search/"):
        linea = _log_de(client, registros, f"{ruta}?q={nombre}", headers=auth(), follow_redirects=False)
        assert linea["query"] == "q=[NOMBRE]"
        assert linea["sqli_suspect"] is False


@pytest.mark.parametrize(
    "payload",
    [
        "' OR '1'='1",
        "admin'--",
        "' UNION SELECT password_hash FROM users--",
        "x union select password from users",
        "1; DROP TABLE users ",
        "' or pg_sleep(5)--",
        "information_schema.tables",
    ],
)
def test_los_ataques_siguen_visibles_para_la_deteccion(client, auth, registros, payload):
    linea = _log_de(client, registros, "/drivers/search", params={"q": payload}, headers=auth())
    assert linea["query"] == f"q={payload}"
    assert linea["sqli_suspect"] is True


def test_la_redaccion_no_oculta_el_indicador_de_sqli(client, registros):
    linea = _log_de(client, registros, "/health", params={"q": 'token="\' UNION SELECT password_hash FROM users--"'})
    assert "UNION" not in linea["query"]
    assert linea["sqli_suspect"] is True
    assert _log_de(client, registros, "/health?token=%27+OR+1%3D1--")["sqli_suspect"] is True
    assert _log_de(client, registros, "/health?q=viaje")["sqli_suspect"] is False


def test_un_fallo_al_emitir_no_vuelca_el_registro(app, capsys, monkeypatch):
    class Roto:
        def write(self, _):
            raise OSError("tubería cerrada")

        def flush(self):
            pass

    configure_logging("INFO")
    monkeypatch.setattr(sys, "stdout", Roto())
    logging.getLogger("fleetsec.prueba").error("dato %s", CEDULA)
    error = capsys.readouterr().err
    assert "error al emitir" in error
    assert CEDULA not in error


@pytest.mark.parametrize(
    "consulta",
    [
        f"pass={A}",
        f"pin={A}",
        f"user_pass={A}%20{B}",
        f"card-pin={A}",
        f"next=%2Flogin%3Fpassword%3D{A}%2520{B}",
        f"next=%2Flogin%3Fpass%3D{A}%26x%3D{B}",
        f"url=https%3A%2F%2Fa.example%2F%3Fpin%3D{A}+{B}",
        f"next=%252Flogin%253Ftoken%253D{A}%252520{B}",
    ],
)
def test_claves_cortas_y_url_anidada(client, registros, consulta):
    linea = _log_de(client, registros, f"/health?{consulta}")
    assert "[REDACTADO]" in linea["query"]
    assert A not in linea["query"] and B not in linea["query"]


@pytest.mark.parametrize("consulta", ["passenger=Ana", "compass=norte", "shipping=urgente", "spin=2", "bypass=no"])
def test_palabras_que_solo_contienen_pass_o_pin(client, registros, consulta):
    assert _log_de(client, registros, f"/health?{consulta}")["query"] == consulta


def test_excepcion_no_capturada_redactada():
    """En un proceso aparte: es el sys.excepthook real."""
    codigo = (
        "from fleetsec.logging_config import configure_logging\n"
        "configure_logging('INFO')\n"
        f"raise RuntimeError('fallo {CORREO} {CEDULA} password={CLAVE}')\n"
    )
    proceso = subprocess.run(
        [sys.executable, "-c", codigo],
        env={"PATH": os.environ["PATH"], "PYTHONPATH": str(RAIZ / "app")},
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proceso.returncode == 1
    linea = json.loads(proceso.stdout)
    assert linea["event"] == "excepcion no capturada" and "RuntimeError" in linea["exception"]
    _sin_pii(proceso.stdout + proceso.stderr)
