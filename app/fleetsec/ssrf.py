"""Cliente HTTP para URL aportadas por el usuario.

Orden de controles: esquema y forma de la URL, allowlist de host y puerto, resolución
DNS, validación de TODAS las direcciones y conexión a la IP ya validada (sin segunda
resolución, lo que impide el DNS rebinding). No sigue redirecciones.
"""

import http.client
import ipaddress
import socket
import ssl
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import urlsplit

TIMEOUT_SECONDS = 5.0
MAX_RESPONSE_BYTES = 64 * 1024
_PUERTOS = {"http": 80, "https": 443}
_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))


class BlockedURL(Exception):
    """La URL no cumple la política. El mensaje es apto para el cliente."""


class FetchError(Exception):
    """El destino permitido no respondió de forma aceptable."""


@dataclass(frozen=True)
class FetchResult:
    status_code: int
    content_type: str
    body: str


Resolver = Callable[[str, int], list[str]]
Dialer = Callable[[str, int, float], socket.socket]


def system_resolver(host: str, port: int) -> list[str]:
    return [info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]


def system_dialer(ip: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((ip, port), timeout=timeout)


def is_public_address(direccion: str) -> bool:
    try:
        ip = ipaddress.ip_address(direccion)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.scope_id or ip.is_site_local:
            return False
        # Formas que encapsulan una IPv4: se valida la dirección de destino real.
        incrustada = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if incrustada is None and any(ip in red for red in _NAT64):
            incrustada = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if incrustada is not None:
            return is_public_address(str(incrustada))
    return ip.is_global and not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    )


class SafeFetcher:
    def __init__(
        self,
        allowed_hosts: frozenset[str],
        resolver: Resolver = system_resolver,
        dialer: Dialer = system_dialer,
        timeout: float = TIMEOUT_SECONDS,
        max_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self.allowed_hosts = allowed_hosts
        self.resolver = resolver
        self.dialer = dialer
        self.timeout = timeout
        self.max_bytes = max_bytes
        self._dns = ThreadPoolExecutor(max_workers=4, thread_name_prefix="dns")

    def check(self, url: str) -> tuple[str, str, int, str]:
        """Valida la forma y la allowlist. Devuelve (esquema, host, puerto, ruta)."""
        if any(c <= " " or c == "\\" or ord(c) > 126 for c in url):
            raise BlockedURL("URL con caracteres no permitidos")
        try:
            partes = urlsplit(url)
            puerto = partes.port
        except ValueError:
            raise BlockedURL("URL mal formada") from None
        if partes.scheme not in _PUERTOS:
            raise BlockedURL("Solo se permiten http y https")
        if "@" in partes.netloc:
            raise BlockedURL("No se admiten credenciales en la URL")
        host = (partes.hostname or "").lower()
        if not host:
            raise BlockedURL("Falta el host")
        if puerto is None:
            puerto = _PUERTOS[partes.scheme]
        nombre = f"[{host}]" if ":" in host else host
        # Una entrada sin puerto autoriza solo 80 y 443; "host:puerto" autoriza ese puerto.
        if not (
            f"{nombre}:{puerto}" in self.allowed_hosts or (nombre in self.allowed_hosts and puerto in _PUERTOS.values())
        ):
            raise BlockedURL("Destino fuera de la lista permitida")
        ruta = partes.path or "/"
        if partes.query:
            ruta += f"?{partes.query}"
        return partes.scheme, host, puerto, ruta

    def resolve(self, host: str, port: int) -> str:
        try:
            direcciones = self._dns.submit(self.resolver, host, port).result(self.timeout)
        except (OSError, UnicodeError, TimeoutError):
            raise FetchError("No se pudo resolver el destino") from None
        if not direcciones or not all(is_public_address(d) for d in direcciones):
            raise BlockedURL("El destino resuelve a una dirección no permitida")
        return direcciones[0]

    def fetch(self, url: str) -> FetchResult:
        esquema, host, puerto, ruta = self.check(url)
        ip = self.resolve(host, puerto)
        conexion = http.client.HTTPConnection(host, puerto, timeout=self.timeout)
        plazo: threading.Timer | None = None
        vencido = threading.Event()
        try:
            sock = self.dialer(ip, puerto, self.timeout)
            conexion.sock = sock
            # El timeout del socket es por operación; el temporizador acota la petición entera.
            crudo = sock.dup()
            plazo = threading.Timer(self.timeout, _cortar, args=(crudo, vencido))
            plazo.daemon = True
            plazo.start()
            if esquema == "https":
                conexion.sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            cabecera_host = f"[{host}]" if ":" in host else host
            if puerto != _PUERTOS[esquema]:
                cabecera_host += f":{puerto}"
            conexion.putrequest("GET", ruta, skip_host=True, skip_accept_encoding=True)
            conexion.putheader("Host", cabecera_host)
            conexion.putheader("User-Agent", "fleetsec-webhook-test")
            conexion.putheader("Accept-Encoding", "identity")
            conexion.putheader("Connection", "close")
            conexion.endheaders()
            respuesta = conexion.getresponse()
            if 300 <= respuesta.status < 400:
                raise BlockedURL("El destino responde con una redirección")
            cuerpo = respuesta.read(self.max_bytes + 1)
            if vencido.is_set():
                raise FetchError("Tiempo de espera agotado")
            if len(cuerpo) > self.max_bytes:
                raise FetchError("Respuesta demasiado grande")
            return FetchResult(
                respuesta.status, respuesta.headers.get_content_type(), cuerpo.decode("utf-8", errors="replace")
            )
        except (OSError, http.client.HTTPException):
            raise FetchError("No se pudo obtener la respuesta del destino") from None
        finally:
            if plazo is not None:
                plazo.cancel()
                crudo.close()
            conexion.close()


def _cortar(sock: socket.socket, vencido: threading.Event) -> None:
    # La marca va antes del corte: la lectura que despierta ya la ve.
    vencido.set()
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
