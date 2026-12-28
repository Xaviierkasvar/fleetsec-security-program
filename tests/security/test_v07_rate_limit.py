"""V-07: límite de intentos. En pruebas LOGIN_MAX_ATTEMPTS=3 (IP y cuenta: 12)."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
import yaml
from conftest import ANA, BETO, RAIZ
from fastapi.testclient import TestClient
from fleetsec import security, server
from fleetsec.client_ip import resolve_client_ip
from fleetsec.config import Settings
from fleetsec.logging_config import configure_logging
from fleetsec.main import create_app
from fleetsec.ratelimit import rate_key


def _login(http, email, password):
    return http.post("/auth/login", json={"email": email, "password": password})


def _es_429(respuesta):
    assert respuesta.status_code == 429
    assert 1 <= int(respuesta.headers["retry-after"]) <= 60


def test_fuerza_bruta_desde_una_ip(client, claves):
    for _ in range(3):
        assert _login(client, ANA, "incorrecta").status_code == 401
    _es_429(_login(client, ANA, "incorrecta"))
    # La contraseña correcta tampoco pasa: el atacante no puede saber si acertó.
    _es_429(_login(client, ANA, claves["usuario"]))


def test_stuffing_contra_muchas_cuentas_desde_una_ip(client):
    for i in range(12):
        assert _login(client, f"victima{i}@fleetsec.example", "incorrecta").status_code == 401
    _es_429(_login(client, "victima99@fleetsec.example", "incorrecta"))


def test_ataque_distribuido_no_bloquea_al_titular(cliente_desde, claves):
    for i in range(4):
        atacante = cliente_desde(f"198.51.100.{10 + i}")
        for _ in range(3):
            assert _login(atacante, ANA, "incorrecta").status_code == 401
    # Cuenta bajo ataque: una IP nueva solo dispone de un intento.
    nuevo = cliente_desde("198.51.100.200")
    assert _login(nuevo, ANA, "incorrecta").status_code == 401
    _es_429(_login(nuevo, ANA, "incorrecta"))
    # El titular entra con su contraseña desde otra IP, y la otra cuenta no se ve afectada.
    assert _login(cliente_desde("192.0.2.50"), ANA, claves["usuario"]).status_code == 200
    otra = cliente_desde("198.51.100.201")
    assert _login(otra, BETO, "incorrecta").status_code == 401
    assert _login(otra, BETO, "incorrecta").status_code == 401


def test_ip_conocida_conserva_el_limite_normal(cliente_desde, claves):
    habitual = cliente_desde("192.0.2.60")
    assert _login(habitual, ANA, claves["usuario"]).status_code == 200
    for i in range(4):
        for _ in range(3):
            _login(cliente_desde(f"198.51.100.{30 + i}"), ANA, "incorrecta")
    assert _login(habitual, ANA, "incorrecta").status_code == 401
    assert _login(habitual, ANA, claves["usuario"]).status_code == 200


def test_cabecera_x_forwarded_for_no_cambia_la_ip(client):
    for i in range(3):
        client.post("/auth/login", json={"email": ANA, "password": "x"}, headers={"X-Forwarded-For": f"10.0.0.{i}"})
    _es_429(client.post("/auth/login", json={"email": ANA, "password": "x"}, headers={"X-Forwarded-For": "10.9.9.9"}))


def test_concurrencia_no_supera_el_limite(cliente_desde):
    with ThreadPoolExecutor(max_workers=8) as hilos:
        estados = list(hilos.map(lambda _: _login(cliente_desde("198.51.100.99"), ANA, "x").status_code, range(12)))
    assert estados.count(401) == 3
    assert estados.count(429) == 9


def test_rechazos_no_alargan_la_ventana(app, client):
    for _ in range(3):
        _login(client, ANA, "x")
    redis = app.state.redis
    claves = redis.keys("rl:*")
    for clave in claves:
        redis.expire(clave, 5)
    _es_429(_login(client, ANA, "x"))
    assert all(0 < redis.ttl(clave) <= 5 for clave in claves)
    assert not any(b"ana" in clave for clave in claves)


def test_sin_redis_no_se_autentica(app, client, claves, monkeypatch):
    from fleetsec.ratelimit import LoginLimiter
    from redis import Redis

    caido = Redis.from_url("redis://127.0.0.1:1/0", socket_connect_timeout=0.2, retry=None)
    monkeypatch.setitem(app.state._state, "limiter", LoginLimiter(caido, 3, 60))
    assert _login(client, ANA, claves["usuario"]).status_code == 503


def test_usuario_normal_no_se_ve_limitado(client, claves):
    assert _login(client, ANA, "incorrecta").status_code == 401
    for _ in range(20):
        assert _login(client, ANA, claves["usuario"]).status_code == 200


def test_respuesta_uniforme_para_usuario_inexistente(cliente_desde, monkeypatch):

    verificaciones = []
    original = security._hasher

    class Espia:
        def verify(self, hash_, clave):
            verificaciones.append(hash_)
            return original.verify(hash_, clave)

    monkeypatch.setattr(security, "_hasher", Espia())
    existente = _login(cliente_desde("192.0.2.70"), ANA, "incorrecta")
    inexistente = _login(cliente_desde("192.0.2.71"), "nadie@fleetsec.example", "incorrecta")
    assert (existente.status_code, existente.json()) == (inexistente.status_code, inexistente.json())
    assert len(verificaciones) == 2


def test_altas_masivas_desde_una_ip(client, alta):
    for _ in range(12):
        assert client.post("/auth/register", json=alta()).status_code == 201
    _es_429(client.post("/auth/register", json=alta()))


class _HasherLento:
    """Cuenta cuántos hashes corren a la vez."""

    def __init__(self, original, duracion=0.03):
        self.original, self.duracion = original, duracion
        self.activos = self.maximo = 0
        self._candado = threading.Lock()

    def _medir(self, operacion, *args):
        with self._candado:
            self.activos += 1
            self.maximo = max(self.maximo, self.activos)
        try:
            time.sleep(self.duracion)
            return operacion(*args)
        finally:
            with self._candado:
                self.activos -= 1

    def hash(self, clave):
        return self._medir(self.original.hash, clave)

    def verify(self, hash_, clave):
        return self._medir(self.original.verify, hash_, clave)


def test_hashes_simultaneos_acotados(cliente_desde, alta, monkeypatch):
    espia = _HasherLento(security._hasher)
    monkeypatch.setattr(security, "_hasher", espia)
    monkeypatch.setattr(security, "HASH_WAIT_SECONDS", 20)

    def pedir(i):
        http = cliente_desde(f"198.51.100.{i + 1}")
        if i % 2:
            return _login(http, f"nadie{i}@fleetsec.example", "x").status_code
        return http.post("/auth/register", json=alta()).status_code

    with ThreadPoolExecutor(max_workers=24) as hilos:
        estados = list(hilos.map(pedir, range(24)))
    assert sorted(set(estados)) == [201, 401]
    assert espia.maximo == security.MAX_HASH_CONCURRENCY


def test_sin_turno_responde_503_y_no_gasta_intento(client, alta, claves, monkeypatch):
    monkeypatch.setattr(security, "HASH_WAIT_SECONDS", 0.01)
    for _ in range(security.MAX_HASH_CONCURRENCY):
        assert security._turnos.acquire(blocking=False)
    try:
        respuestas = [_login(client, ANA, claves["usuario"]) for _ in range(5)]
        respuestas.append(client.post("/auth/register", json=alta()))
        for respuesta in respuestas:
            assert respuesta.status_code == 503
            assert respuesta.headers["retry-after"] == "1"
    finally:
        for _ in range(security.MAX_HASH_CONCURRENCY):
            security._turnos.release()
    assert _login(client, ANA, claves["usuario"]).status_code == 200


def test_el_limite_de_memoria_admite_los_hashes():
    servicio = yaml.safe_load((RAIZ / "docker-compose.yml").read_text())["services"]["app"]
    limite_mib = int(servicio["mem_limit"].removesuffix("m"))
    hashes_mib = security.MAX_HASH_CONCURRENCY * security._hasher.memory_cost // 1024
    # Medido: unos 200 KiB por conexión con el cuerpo a medias y unos 150 MiB de proceso.
    conexiones_mib = (server.MAX_CONNECTIONS + server.LOCAL_RESERVE) * 200 // 1024
    assert 150 + hashes_mib + conexiones_mib <= limite_mib * 0.9
    assert servicio["memswap_limit"] == servicio["mem_limit"]


@pytest.mark.parametrize(
    ("saltos", "cabeceras", "esperada"),
    [
        (0, ["6.6.6.6"], "10.0.0.1"),
        (1, ["6.6.6.6, 203.0.113.7"], "203.0.113.7"),
        (2, ["6.6.6.6, 203.0.113.7, 130.176.0.1"], "203.0.113.7"),
        (2, ["6.6.6.6", "203.0.113.7", "130.176.0.1"], "203.0.113.7"),
        (2, ["203.0.113.7"], "10.0.0.1"),
        (2, [], "10.0.0.1"),
        (1, ["203.0.113.7, no-es-ip"], "10.0.0.1"),
        (1, ["203.0.113.7:4444"], "10.0.0.1"),
        (1, ["fe80::1%eth0"], "10.0.0.1"),
        (1, [""], "10.0.0.1"),
        (1, ["2001:DB8:0:0:0:0:0:1"], "2001:db8::1"),
    ],
    ids=str,
)
def test_ip_segun_proxies_de_confianza(saltos, cabeceras, esperada):
    scope = {"client": ("10.0.0.1", 1), "headers": [(b"x-forwarded-for", v.encode()) for v in cabeceras]}
    assert resolve_client_ip(scope, saltos) == esperada


@pytest.fixture(scope="module")
def tras_proxies(app, entorno):
    """Misma base y Redis, con dos proxies de confianza delante (CloudFront y ALB)."""
    aplicacion = create_app(Settings(**{**entorno, "trusted_proxy_hops": 2}))
    return TestClient(aplicacion, client=("10.0.1.5", 40000))


def _login_via(http, cliente, password, falsificado="192.0.2.99"):
    cadena = f"{falsificado}, {cliente}, 130.176.0.1"
    return http.post("/auth/login", json={"email": ANA, "password": password}, headers={"X-Forwarded-For": cadena})


def test_tras_proxy_el_prefijo_falsificado_no_evade_el_limite(app, tras_proxies):
    for i in range(3):
        assert _login_via(tras_proxies, "203.0.113.66", "x", f"10.9.9.{i}").status_code == 401
    _es_429(_login_via(tras_proxies, "203.0.113.66", "x", "10.9.9.200"))


def test_tras_proxy_un_tercero_no_agota_al_titular(app, tras_proxies, claves):
    for _ in range(14):
        # El atacante intenta hacerse pasar por el titular al principio de la cadena.
        _login_via(tras_proxies, "203.0.113.66", "x", "203.0.113.20")
    assert _login_via(tras_proxies, "203.0.113.20", claves["usuario"]).status_code == 200


@pytest.mark.parametrize(
    ("ip", "clave"),
    [
        ("2001:db8:1:1::1", "2001:db8:1:1::/64"),
        ("2001:db8:1:1:ffff:ffff:ffff:ffff", "2001:db8:1:1::/64"),
        ("2001:db8:1:2::1", "2001:db8:1:2::/64"),
        ("::ffff:203.0.113.9", "203.0.113.9"),
        ("203.0.113.9", "203.0.113.9"),
        ("desconocida", "desconocida"),
    ],
)
def test_unidad_limitada(ip, clave):
    assert rate_key(ip) == clave


def test_rotar_dentro_de_un_64_no_evade_el_limite_de_login(cliente_desde):
    estados = [_login(cliente_desde(f"2001:db8:1:1::{i + 1:x}"), ANA, "x").status_code for i in range(10)]
    assert estados == [401] * 3 + [429] * 7
    assert _login(cliente_desde("2001:db8:1:2::1"), ANA, "x").status_code == 401


def test_rotar_dentro_de_un_64_no_evade_el_limite_de_registro(cliente_desde, alta):
    for i in range(12):
        assert cliente_desde(f"2001:db8:2:2::{i + 1:x}").post("/auth/register", json=alta()).status_code == 201
    _es_429(cliente_desde("2001:db8:2:2::ffff").post("/auth/register", json=alta()))


def test_ipv4_mapeada_comparte_contador_con_ipv4(cliente_desde):
    for _ in range(3):
        assert _login(cliente_desde("203.0.113.40"), ANA, "x").status_code == 401
    _es_429(_login(cliente_desde("::ffff:203.0.113.40"), ANA, "x"))


def test_el_log_conserva_la_ip_completa(cliente_desde, capsys):
    configure_logging("INFO")
    capsys.readouterr()
    cliente_desde("2001:db8:1:1::abcd").get("/health")
    assert '"src_ip": "2001:db8:1:1::abcd"' in capsys.readouterr().out
